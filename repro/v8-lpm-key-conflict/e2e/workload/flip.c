// LD_PRELOAD workload for the V8/native pid_page_to_mapping_info key conflict.
//
// The constructor reserves a 64 KiB aligned window R of FLIP_PAGES pages and
// fills it with an anonymous r-x copy of the target library's code (file offset
// 0x1000 onwards). A background thread then keeps executing flipT_spin inside R
// and polls the control directory FLIP_CTL for commands, one file per command:
//
//   B      replace R with a MAP_FIXED file-backed r-x mapping of the same bytes
//   A      replace R with an anonymous r-x copy again
//   T<n>   map a fresh page of the trigger library and run it for ~1 s, which
//          is an unknown PC for the profiler and requests a resync
//   X      exit the process
//
// Each command file is renamed to <cmd>.done after it was executed, with the
// CLOCK_REALTIME ns timestamp written into it. Region info goes to FLIP_CTL/region,
// the TID of the spinning thread to FLIP_CTL/tid.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PG 4096UL
typedef unsigned long (*spin_fn)(unsigned long);

static char *R;
static size_t len;
static int tfd, gfd;
static unsigned long fnoff, toff;
static const char *ctl;
static unsigned long spin_n = 8000000;

static long long now_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void to_anon(void)
{
  // Map writable anonymous memory over R, copy the code, make it r-x.
  if (mmap(R, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != R)
    _exit(90);
  if (pread(tfd, R, len, PG) != (ssize_t)len)
    _exit(91);
  mprotect(R, len, PROT_READ | PROT_EXEC);
}

static void to_file(void)
{
  if (mmap(R, len, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, tfd, PG) != R)
    _exit(92);
}

static void trigger(void)
{
  char *p = mmap(0, 4 * PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, gfd, PG);
  if (p == MAP_FAILED)
    _exit(93);
  // ~0.5 s of CPU in the fresh page, so that it is sampled a few dozen times.
  for (int i = 0; i < 100; i++) {
    ((spin_fn)(p + toff))(spin_n);
    usleep(2000);
  }
  // Keep the mapping: unmapping it would only add churn.
}

static int take(const char *cmd)
{
  char a[512], b[512];
  snprintf(a, sizeof a, "%s/%s", ctl, cmd);
  if (access(a, F_OK) != 0)
    return 0;
  snprintf(b, sizeof b, "%s/%s.done", ctl, cmd);
  return rename(a, b) == 0;
}

static void done(const char *cmd)
{
  char b[512];
  snprintf(b, sizeof b, "%s/%s.done", ctl, cmd);
  FILE *f = fopen(b, "w");
  if (f) {
    fprintf(f, "%lld\n", now_ns());
    fclose(f);
  }
}

static void *thr(void *arg)
{
  (void)arg;
  char p[512];
  snprintf(p, sizeof p, "%s/tid", ctl);
  FILE *f = fopen(p, "w");
  if (f) {
    fprintf(f, "%ld\n", (long)syscall(SYS_gettid));
    fclose(f);
  }
  for (;;) {
    // Roughly half of the time in R: spin a few ms, sleep 4 ms.
    for (int i = 0; i < 10; i++) {
      ((spin_fn)(R + fnoff))(spin_n);
      usleep(4000);
    }
    if (take("B")) { to_file(); done("B"); }
    if (take("A")) { to_anon(); done("A"); }
    for (int n = 0; n < 100; n++) {
      char c[8];
      snprintf(c, sizeof c, "T%d", n);
      if (take(c)) { trigger(); done(c); }
    }
    if (take("X")) { done("X"); _exit(0); }
  }
  return 0;
}

__attribute__((constructor)) static void init(void)
{
  const char *target = getenv("FLIP_TARGET");
  if (!target)
    return;
  ctl = getenv("FLIP_CTL");
  len = strtoul(getenv("FLIP_PAGES") ?: "4", 0, 0) * PG;
  fnoff = strtoul(getenv("FLIP_FN") ?: "0", 0, 0);
  toff = strtoul(getenv("FLIP_TRIG_FN") ?: "0", 0, 0);
  spin_n = strtoul(getenv("FLIP_SPIN") ?: "8000000", 0, 0);
  tfd = open(target, O_RDONLY);
  gfd = open(getenv("FLIP_TRIG"), O_RDONLY);
  if (tfd < 0 || gfd < 0)
    _exit(94);
  unsetenv("LD_PRELOAD");
  char *raw = mmap(0, len + 0x10000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  R = (char *)(((unsigned long)raw + 0xffff) & ~0xffffUL);
  to_anon();
  char p[512];
  snprintf(p, sizeof p, "%s/region", ctl);
  FILE *f = fopen(p, "w");
  if (f) {
    fprintf(f, "%d %#lx %#lx %#lx\n", getpid(), (unsigned long)R, (unsigned long)R + len,
            (unsigned long)R + fnoff);
    fclose(f);
  }
  pthread_t t;
  pthread_create(&t, 0, thr, 0);
  pthread_detach(t);
}
