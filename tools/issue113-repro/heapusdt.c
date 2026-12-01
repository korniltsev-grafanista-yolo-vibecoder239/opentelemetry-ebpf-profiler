// heapusdt: a minimal workload that fires the otel_memory:alloc USDT probe
// used by the heap probe (probes/heap, support/ebpf/heap_usdt.ebpf.c).
//
// Every worker thread calls a small chain of functions that ends in an
// allocation and an otel_memory:alloc(ptr, size, weighted_bytes) USDT site.
// Between hits it spins for a configurable time, so the thread stays
// CPU-bound and is regularly preempted by the scheduler; with the heap probe
// attached a good fraction of those preemptions land while the uprobe BPF
// program is unwinding.
//
// Build: gcc -O1 -g -fno-omit-frame-pointer -pthread -o heapusdt heapusdt.c
// Usage: heapusdt [threads] [spin_us] [seconds] [sleep_us]
//
// With sleep_us > 0 the workers never hit the USDT site; they spin for
// spin_us and sleep for sleep_us in a loop. That makes a C (non-Go) "other
// task" for the reproducer: a probe unwind of it fills no Go label section.
//
// The USDT note is written by hand (no sys/sdt.h needed); it follows the
// SystemTap SDT v3 note layout.

#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define OTEL_ALLOC_USDT(a1, a2, a3)                                                          \
  __asm__ __volatile__(                                                                     \
    "990: nop\n"                                                                            \
    ".pushsection .note.stapsdt,\"?\",\"note\"\n"                                           \
    ".balign 4\n"                                                                           \
    ".4byte 992f-991f, 994f-993f, 3\n"                                                      \
    "991: .asciz \"stapsdt\"\n"                                                             \
    "992: .balign 4\n"                                                                      \
    "993: .8byte 990b\n"                                                                    \
    ".8byte _.stapsdt.base\n"                                                               \
    ".8byte 0\n"                                                                            \
    ".asciz \"otel_memory\"\n"                                                              \
    ".asciz \"alloc\"\n"                                                                    \
    ".asciz \"8@%0 8@%1 8@%2\"\n"                                                           \
    "994: .balign 4\n"                                                                      \
    ".popsection\n"                                                                         \
    ".ifndef _.stapsdt.base\n"                                                              \
    ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n"                 \
    ".weak _.stapsdt.base\n"                                                                \
    ".hidden _.stapsdt.base\n"                                                              \
    "_.stapsdt.base: .space 1\n"                                                            \
    ".size _.stapsdt.base, 1\n"                                                             \
    ".popsection\n"                                                                         \
    ".endif\n"                                                                              \
    :                                                                                       \
    : "r"((uint64_t)(a1)), "r"((uint64_t)(a2)), "r"((uint64_t)(a3)))

static volatile uint64_t sink;
static long spin_ns = 200000;
static long sleep_ns;
static volatile int stop;

static uint64_t now_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

__attribute__((noinline)) static void *traced_alloc(size_t size)
{
  void *p = malloc(size);
  OTEL_ALLOC_USDT(p, size, size);
  return p;
}

// A few distinct frames so every hit unwinds a non-trivial native stack.
__attribute__((noinline)) static void *level3(size_t n) { void *p = traced_alloc(n); sink += (uintptr_t)p; return p; }
__attribute__((noinline)) static void *level2(size_t n) { void *p = level3(n + 8); sink ^= 1; return p; }
__attribute__((noinline)) static void *level1(size_t n) { void *p = level2(n + 8); sink += 2; return p; }

__attribute__((noinline)) static void spin(long ns)
{
  uint64_t end = now_ns() + (uint64_t)ns;
  while (now_ns() < end) {
    for (int i = 0; i < 64; i++)
      sink += (uint64_t)i;
  }
}

static void *worker(void *arg)
{
  uint64_t hits = 0;
  (void)arg;
  while (!stop) {
    if (sleep_ns) {
      struct timespec ts = {.tv_sec = 0, .tv_nsec = sleep_ns};
      spin(spin_ns);
      nanosleep(&ts, NULL);
      continue;
    }
    free(level1(32 + (hits & 63)));
    hits++;
    spin(spin_ns);
  }
  return (void *)(uintptr_t)hits;
}

int main(int argc, char **argv)
{
  int threads = argc > 1 ? atoi(argv[1]) : 1;
  spin_ns     = (argc > 2 ? atol(argv[2]) : 200) * 1000;
  int seconds = argc > 3 ? atoi(argv[3]) : 0;
  sleep_ns    = (argc > 4 ? atol(argv[4]) : 0) * 1000;
  if (sleep_ns >= 1000000000L)
    sleep_ns = 999999999L;
  if (threads < 1 || threads > 64)
    threads = 1;

  pthread_t tids[64];
  for (int i = 0; i < threads; i++)
    pthread_create(&tids[i], NULL, worker, NULL);

  if (seconds > 0) {
    sleep((unsigned)seconds);
    stop = 1;
  } else {
    for (;;)
      pause();
  }
  uint64_t total = 0;
  for (int i = 0; i < threads; i++) {
    void *r;
    pthread_join(tids[i], &r);
    total += (uint64_t)(uintptr_t)r;
  }
  fprintf(stderr, "heapusdt: %d threads, %llu USDT hits in %d s\n", threads,
          (unsigned long long)total, seconds);
  return 0;
}
