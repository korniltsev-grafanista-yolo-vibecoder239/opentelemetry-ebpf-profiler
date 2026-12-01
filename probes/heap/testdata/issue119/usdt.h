// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Minimal SystemTap SDT note for otel_memory:alloc(ptr, size, weighted_bytes),
// written by hand so the test does not need sys/sdt.h. Each USDT_ALLOC emits a
// one-byte nop as the probe site and a .note.stapsdt entry pointing at it.
#pragma once
#include <stdint.h>

#define U119_SDT_BASE                                                          \
  ".ifndef _.stapsdt.base\n"                                                   \
  ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n"      \
  ".weak _.stapsdt.base\n.hidden _.stapsdt.base\n"                             \
  "_.stapsdt.base: .space 1\n.size _.stapsdt.base, 1\n.popsection\n.endif\n"

#define U119_NOTE                                                              \
  ".pushsection .note.stapsdt,\"?\",\"note\"\n.balign 4\n"                     \
  ".4byte 992f-991f, 994f-993f, 3\n"                                           \
  "991: .asciz \"stapsdt\"\n992: .balign 4\n"                                  \
  "993: .8byte 990b\n.8byte _.stapsdt.base\n.8byte 0\n"                        \
  ".asciz \"otel_memory\"\n.asciz \"alloc\"\n.asciz \"8@%0 8@%1 8@%2\"\n"      \
  "994: .balign 4\n.popsection\n" U119_SDT_BASE

#define USDT_ALLOC(a, b, c)                                                    \
  __asm__ __volatile__("990: nop\n" U119_NOTE ::"r"((uint64_t)(a)),            \
                       "r"((uint64_t)(b)), "r"((uint64_t)(c)))
