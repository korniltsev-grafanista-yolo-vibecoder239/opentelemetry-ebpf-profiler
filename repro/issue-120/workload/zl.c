// zl: a multi-threaded process whose thread-group leader can exit while the
// worker threads keep running (a "zombie leader" process), for issue 120.
//
//   zl [-m keep|exit|late] [-L secs] [-s secs] [-w workers] [-x secs] [-q]
//
//   -m keep  the leader joins the workers (normal process)
//   -m exit  the leader calls pthread_exit() right after starting the workers
//   -m late  the leader calls pthread_exit() after -L seconds (default 3)
//   -s       total run time in seconds (default 30)
//   -w       number of worker threads (default 2)
//   -x       worker 0 exits after this many seconds (default: never); the
//            other workers keep running
//   -D       the reporter thread dlopen()s libz.so.1 at this time (default:
//            never); the new executable mapping makes the profiler (re)sync
//            the process, with the reporter's TID in the mmap event
//   -i       milliseconds between worker iterations (default 20)
//   -q       only print the TID line and the final summary
//
// Every worker calls zl_tick() and fires the USDT probe otel_memory:alloc
// (the heap probe's provider/name, three unsigned 8-byte arguments, with a
// semaphore) every 20 ms (-i), and every 25th iteration calls fork() (libc
// _Fork) and reaps the child.
//
// The process observes its own instrumentation once per second and prints:
//   sem    the otel_memory:alloc semaphore; the kernel increments it once per
//          attached uprobe that carries a ref_ctr_offset for this mm
//   tick   first byte of zl_tick (cc = a uprobe breakpoint is installed)
//   fork   first byte of libc _Fork (cc = a uprobe breakpoint is installed)
//   alive  live threads in /proc/self/task, leader state from /proc/self/stat
//
// Output line formats (stdout, line buffered):
//   TIDS pid=<pid> leader=<pid> reporter=<tid> workers=<tid>,<tid>,...
//   T t=<s> sem=<n> tick=<xx> fork=<xx> threads=<n> leader=<state> ticks=<n> forks=<n>
//   EXIT tid=<tid> t=<s>
//   SUMMARY ...
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Semaphore in the .probes section, as <sys/sdt.h> does it.
__attribute__((section(".probes"), used)) volatile unsigned short otel_memory_alloc_semaphore;

// Minimal stand-in for STAP_PROBE3 from <sys/sdt.h> (not installed here):
// emits a .note.stapsdt entry with three unsigned 8-byte register arguments.
#define ZL_USDT_ALLOC(a1, a2, a3)                                                   \
  __asm__ __volatile__("990: nop\n"                                                 \
                       ".pushsection .note.stapsdt,\"?\",\"note\"\n"                \
                       ".balign 4\n"                                                \
                       ".4byte 992f-991f, 994f-993f, 3\n"                           \
                       "991: .asciz \"stapsdt\"\n"                                  \
                       "992: .balign 4\n"                                           \
                       "993: .8byte 990b\n"                                         \
                       ".8byte _.stapsdt.base\n"                                    \
                       ".8byte otel_memory_alloc_semaphore\n"                       \
                       ".asciz \"otel_memory\"\n"                                   \
                       ".asciz \"alloc\"\n"                                         \
                       ".asciz \"8@%0 8@%1 8@%2\"\n"                                \
                       "994: .balign 4\n"                                           \
                       ".popsection\n"                                              \
                       ".ifndef _.stapsdt.base\n"                                   \
                       ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n" \
                       ".weak _.stapsdt.base\n"                                     \
                       ".hidden _.stapsdt.base\n"                                   \
                       "_.stapsdt.base: .space 1\n"                                 \
                       ".size _.stapsdt.base, 1\n"                                  \
                       ".popsection\n"                                              \
                       ".endif\n"                                                   \
                       :                                                            \
                       : "r"((uint64_t)(a1)), "r"((uint64_t)(a2)), "r"((uint64_t)(a3)))

static int secs = 30, nworkers = 2, w0exit = -1, quiet, interval_ms = 20, dlopen_at = -1;
static atomic_ulong ticks, forks;
static volatile unsigned long sink;
static struct timespec t0;

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (t.tv_sec - t0.tv_sec) + (t.tv_nsec - t0.tv_nsec) / 1e9;
}

__attribute__((noinline, used)) void zl_tick(unsigned long i) {
  sink += i;
  __asm__ __volatile__("" ::: "memory");
}

__attribute__((noinline)) static void alloc_site(void *p, uint64_t size) {
  // Fire unconditionally (real users would test the semaphore first).
  ZL_USDT_ALLOC(p, size, size * 4);
}

static unsigned char first_byte(void *addr) { return addr ? *(volatile unsigned char *)addr : 0; }

static int count_threads(void) {
  DIR *d = opendir("/proc/self/task");
  int n = 0;
  struct dirent *e;
  if (!d) return -1;
  while ((e = readdir(d)))
    if (e->d_name[0] != '.') n++;
  closedir(d);
  return n;
}

static char leader_state(void) {
  char buf[512];
  FILE *f = fopen("/proc/self/stat", "r");
  if (!f) return '?';
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  char *p = strrchr(buf, ')');
  return p && p[1] && p[2] ? p[2] : '?';
}

static void *fork_fn;
static atomic_long wtids[64];
static long reporter_tid;

static void *worker(void *arg) {
  long idx = (long)arg;
  unsigned long n = 0;
  if (idx < 64) atomic_store(&wtids[idx], (long)syscall(SYS_gettid));
  while (now() < secs) {
    if (idx == 0 && w0exit >= 0 && now() >= w0exit) {
      printf("EXIT tid=%ld t=%.1f\n", (long)syscall(SYS_gettid), now());
      return NULL;
    }
    zl_tick(n);
    alloc_site(&n, 64 + idx);
    atomic_fetch_add(&ticks, 1);
    if (++n % 25 == 0) {
      pid_t c = fork();
      if (c == 0) _exit(0);
      if (c > 0) waitpid(c, NULL, 0);
      atomic_fetch_add(&forks, 1);
    }
    usleep(interval_ms * 1000);
  }
  return NULL;
}

static void *reporter(void *arg) {
  (void)arg;
  reporter_tid = (long)syscall(SYS_gettid);
  unsigned char tick_max = 0, fork_max = 0;
  unsigned sem_max = 0, cc_tick = 0, cc_fork = 0, samples = 0;
  while (now() < secs - 0.5) {
    usleep(1000000);
    if (dlopen_at >= 0 && now() >= dlopen_at) {
      void *h = dlopen("libz.so.1", RTLD_NOW);
      printf("DLOPEN tid=%ld t=%.1f %s\n", (long)syscall(SYS_gettid), now(), h ? "ok" : dlerror());
      dlopen_at = -1;
    }
    unsigned sem = otel_memory_alloc_semaphore;
    unsigned char tb = first_byte((void *)zl_tick), fb = first_byte(fork_fn);
    samples++;
    if (sem > sem_max) sem_max = sem;
    if (tb == 0xcc) cc_tick++;
    if (fb == 0xcc) cc_fork++;
    (void)tick_max;
    (void)fork_max;
    if (!quiet)
      printf("T t=%.0f sem=%u tick=%02x fork=%02x threads=%d leader=%c ticks=%lu forks=%lu\n", now(),
             sem, tb, fb, count_threads(), leader_state(), atomic_load(&ticks), atomic_load(&forks));
  }
  printf("SUMMARY pid=%d samples=%u sem_max=%u tick_cc=%u fork_cc=%u leader=%c ticks=%lu forks=%lu\n",
         getpid(), samples, sem_max, cc_tick, cc_fork, leader_state(), atomic_load(&ticks),
         atomic_load(&forks));
  return NULL;
}

int main(int argc, char **argv) {
  const char *mode = "keep";
  int late = 3, opt;
  while ((opt = getopt(argc, argv, "m:L:s:w:x:i:D:q")) != -1) {
    switch (opt) {
    case 'm': mode = optarg; break;
    case 'L': late = atoi(optarg); break;
    case 's': secs = atoi(optarg); break;
    case 'w': nworkers = atoi(optarg); if (nworkers > 64) nworkers = 64; break;
    case 'x': w0exit = atoi(optarg); break;
    case 'i': interval_ms = atoi(optarg); break;
    case 'D': dlopen_at = atoi(optarg); break;
    case 'q': quiet = 1; break;
    default: fprintf(stderr, "usage: see source\n"); return 2;
    }
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  clock_gettime(CLOCK_MONOTONIC, &t0);
  fork_fn = dlsym(RTLD_DEFAULT, "_Fork");

  pthread_t *th = calloc(nworkers + 1, sizeof(*th));
  for (long i = 0; i < nworkers; i++) pthread_create(&th[i], NULL, worker, (void *)i);
  pthread_create(&th[nworkers], NULL, reporter, NULL);

  // Report the worker TIDs (worker 0 first) and the reporter TID.
  for (int i = 0; i < nworkers && i < 64; i++)
    while (!atomic_load(&wtids[i])) usleep(1000);
  while (!reporter_tid) usleep(1000);
  char line[4096];
  int off = snprintf(line, sizeof(line), "TIDS pid=%d leader=%d reporter=%ld workers=", getpid(),
                     getpid(), reporter_tid);
  for (int i = 0; i < nworkers && i < 64; i++)
    off += snprintf(line + off, sizeof(line) - off, "%s%ld", i ? "," : "", atomic_load(&wtids[i]));
  printf("%s\n", line);

  if (!strcmp(mode, "exit")) pthread_exit(NULL);
  if (!strcmp(mode, "late")) {
    while (now() < late) usleep(10000);
    printf("LEADER_EXIT t=%.1f\n", now());
    pthread_exit(NULL);
  }
  for (int i = 0; i <= nworkers; i++) pthread_join(th[i], NULL);
  return 0;
}
