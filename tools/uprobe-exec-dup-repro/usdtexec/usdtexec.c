// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
//
// usdtexec: a process with an otel_memory:alloc USDT (the heap probe's contract)
// that execs itself once, keeping its PID, so the heap probe sees the same file
// mapped again at a new address.
//
//   usdtexec <wait-seconds>       stage 1: sleep, then execv(/proc/self/exe, "stage2")
//   usdtexec stage2 <wait-seconds> stage 2: sleep, fire the USDT 1000 times, sleep forever
//
// The SDT note is written by hand (same layout as <sys/sdt.h>, note type 3), so
// no systemtap headers are needed. Build: clang -O1 -o usdtexec usdtexec.c
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

__asm__(".ifndef _.stapsdt.base\n"
        ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n"
        ".weak _.stapsdt.base\n"
        ".hidden _.stapsdt.base\n"
        "_.stapsdt.base: .space 1\n"
        ".size _.stapsdt.base, 1\n"
        ".popsection\n"
        ".endif\n");

#define OTEL_MEMORY_ALLOC(ptr, size, weighted)                                 \
  __asm__ __volatile__("990: nop\n"                                            \
                       ".pushsection .note.stapsdt,\"\",\"note\"\n"            \
                       ".balign 4\n"                                           \
                       ".4byte 992f-991f, 994f-993f, 3\n"                      \
                       "991: .asciz \"stapsdt\"\n"                             \
                       "992: .balign 4\n"                                      \
                       "993: .8byte 990b\n"                                    \
                       ".8byte _.stapsdt.base\n"                               \
                       ".8byte 0\n"                                            \
                       ".asciz \"otel_memory\"\n"                              \
                       ".asciz \"alloc\"\n"                                    \
                       ".asciz \"8@%0 8@%1 8@%2\"\n"                           \
                       "994: .balign 4\n"                                      \
                       ".popsection\n" ::"r"((uint64_t)(ptr)),                 \
                       "r"((uint64_t)(size)), "r"((uint64_t)(weighted)))

static void nap(double s) {
  struct timespec ts = {(time_t)s, (long)((s - (time_t)s) * 1e9)};
  nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
  if (argc >= 3 && strcmp(argv[1], "stage2") == 0) {
    nap(atof(argv[2]));
    for (int i = 0; i < 1000; i++) {
      void *p = malloc(64);
      OTEL_MEMORY_ALLOC(p, 64, 64);
      free(p);
    }
    for (;;)
      pause();
  }
  if (argc < 2)
    return 2;
  nap(atof(argv[1]));
  char *args[] = {argv[0], "stage2", argv[1], NULL};
  execv("/proc/self/exe", args);
  return 1;
}
