// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Shared library with 16 otel_memory:alloc USDT sites. The sites sit in four
// page-aligned functions, so the text segment spans several pages and a partial
// munmap can remove some sites while others stay mapped.
#include "usdt.h"

static volatile uint64_t sink;

#define SITE(n) USDT_ALLOC(&sink, sz + (n), (sz + (n)) * 64)
#define FOUR(b) SITE(b); SITE(b + 1); SITE(b + 2); SITE(b + 3)

__attribute__((noinline, aligned(4096))) void u119_fire0(uint64_t sz) { FOUR(0); sink += sz; }
__attribute__((noinline, aligned(4096))) void u119_fire1(uint64_t sz) { FOUR(4); sink += sz; }
__attribute__((noinline, aligned(4096))) void u119_fire2(uint64_t sz) { FOUR(8); sink += sz; }
__attribute__((noinline, aligned(4096))) void u119_fire3(uint64_t sz) { FOUR(12); sink += sz; }

void u119_fire(int n)
{
  for (int i = 0; i < n; i++) {
    uint64_t sz = 16 + (uint64_t)(i & 1023);
    u119_fire0(sz);
    u119_fire1(sz);
    u119_fire2(sz);
    u119_fire3(sz);
  }
}
