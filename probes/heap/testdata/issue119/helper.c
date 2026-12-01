// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Workload for grafana/opentelemetry-ebpf-profiler#119 (heap probe usdt_specs
// entries leaking for unmapped libraries).
//
//   helper                       read commands from stdin, one reply line each
//   helper --loop LIB C MS N H   leaker: C times dlopen LIB at a new address,
//                                fire N times, sleep MS and dlclose; then
//                                sleep H seconds with LIB unmapped and exit
//   helper --canary LIB SECS N   dlopen LIB once and fire N times per second
//
// Commands: dlopen PATH | dlmopen PATH | dlclose IDX | fire IDX N |
//           filler PAGES | map PATH OFF LEN [ADDR] | unmap ADDR LEN |
//           peek ADDR | quit
// Numbers may be decimal or 0x-prefixed hex. Replies are "ok [VALUE]" or "err MSG".
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static void *handles[1024];
static int nhandles;

static void msleep(long ms)
{
  struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&t, 0);
}

static double now(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}

static void fire(void *h, int n)
{
  void (*f)(int) = (void (*)(int))dlsym(h, "u119_fire");
  if (f)
    f(n);
}

// A one-page anonymous mapping that is never freed. Placing one before each
// dlopen makes the loader pick a new address for the library every time.
static void *filler(long pages)
{
  return mmap(0, pages * 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static int loop(const char *lib, int cycles, int ms, int n, int hold)
{
  for (int it = 0; it < cycles; it++) {
    void *h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
      fprintf(stderr, "dlopen: %s\n", dlerror());
      return 1;
    }
    Dl_info info = {0};
    void *f = dlsym(h, "u119_fire");
    dladdr(f, &info);
    fprintf(stderr, "cycle %d base %p\n", it, info.dli_fbase);
    fire(h, n);
    msleep(ms);
    dlclose(h);
    // Block the first page of the old load address so that the next dlopen
    // cannot reuse it: every cycle maps the sites at new addresses.
    mmap(info.dli_fbase, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  }
  printf("cycles done\n");
  fflush(stdout);
  msleep(hold * 1000L);
  return 0;
}

static int canary(const char *lib, int secs, int n)
{
  void *h = dlopen(lib, RTLD_NOW);
  if (!h) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    return 1;
  }
  double end = now() + secs;
  while (now() < end) {
    fire(h, n);
    msleep(1000);
  }
  return 0;
}

int main(int argc, char **argv)
{
  if (argc == 7 && !strcmp(argv[1], "--loop"))
    return loop(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6]));
  if (argc == 5 && !strcmp(argv[1], "--canary"))
    return canary(argv[2], atoi(argv[3]), atoi(argv[4]));

  setvbuf(stdout, 0, _IOLBF, 0);
  printf("ready\n");
  char line[4096];
  while (fgets(line, sizeof line, stdin)) {
    char cmd[32] = "", a[4096] = "";
    unsigned long long x = 0, y = 0, z = 0;
    int nf = sscanf(line, "%31s %4095s %lli %lli %lli", cmd, a, &x, &y, &z);
    if (!strcmp(cmd, "dlopen") || !strcmp(cmd, "dlmopen")) {
      void *h = cmd[2] == 'm' ? dlmopen(LM_ID_NEWLM, a, RTLD_NOW) : dlopen(a, RTLD_NOW | RTLD_LOCAL);
      if (!h || nhandles == 1024) {
        printf("err %s\n", dlerror());
        continue;
      }
      handles[nhandles] = h;
      printf("ok %d\n", nhandles++);
    } else if (!strcmp(cmd, "dlclose") || !strcmp(cmd, "fire")) {
      unsigned long long idx = strtoull(a, 0, 0);
      if (idx >= (unsigned long long)nhandles || !handles[idx]) {
        printf("err bad handle\n");
        continue;
      }
      if (cmd[0] == 'f') {
        fire(handles[idx], (int)x);
      } else {
        dlclose(handles[idx]);
        handles[idx] = 0;
      }
      printf("ok\n");
    } else if (!strcmp(cmd, "filler")) {
      void *p = filler(strtol(a, 0, 0));
      printf(p == MAP_FAILED ? "err %p\n" : "ok %p\n", p);
    } else if (!strcmp(cmd, "map") && nf >= 4) {
      int fd = open(a, O_RDONLY);
      if (fd < 0) {
        printf("err open: %s\n", strerror(errno));
        continue;
      }
      void *want = nf >= 5 ? (void *)(uintptr_t)z : 0;
      void *p = mmap(want, y, PROT_READ | PROT_EXEC, MAP_PRIVATE | (want ? MAP_FIXED : 0), fd, x);
      close(fd);
      if (p == MAP_FAILED)
        printf("err mmap: %s\n", strerror(errno));
      else
        printf("ok %p\n", p);
    } else if (!strcmp(cmd, "unmap") && nf >= 3) {
      if (munmap((void *)(uintptr_t)strtoull(a, 0, 0), x))
        printf("err munmap: %s\n", strerror(errno));
      else
        printf("ok\n");
    } else if (!strcmp(cmd, "peek")) {
      printf("ok %02x\n", *(volatile unsigned char *)(uintptr_t)strtoull(a, 0, 0));
    } else if (!strcmp(cmd, "quit")) {
      return 0;
    } else {
      printf("err unknown command\n");
    }
  }
  return 0;
}
