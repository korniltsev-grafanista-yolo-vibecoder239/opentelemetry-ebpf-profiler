// spinat LIB FILEOFF FNOFF ADDR SECONDS
// Maps LIB r-x from file offset FILEOFF at the fixed address ADDR (length 2 MiB
// + 1 page, MAP_FIXED_NOREPLACE), then calls the code at ADDR + FNOFF (the
// libsled.so NOP sled) until SIGALRM ends the process after SECONDS.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 6) {
    fprintf(stderr, "usage: spinat LIB FILEOFF FNOFF ADDR SECONDS\n");
    return 2;
  }
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) { perror("open"); return 1; }
  unsigned long off = strtoul(argv[2], 0, 0), fn = strtoul(argv[3], 0, 0);
  unsigned long addr = strtoul(argv[4], 0, 0);
  size_t len = (2UL << 20) + 4096;
  void *p = mmap((void *)addr, len, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, off);
  if (p == MAP_FAILED) { perror("mmap"); return 1; }
  if ((unsigned long)p != addr) { fprintf(stderr, "mapped at %p\n", p); return 1; }
  fprintf(stderr, "SPINAT pid %d sled %#lx-%#lx\n", getpid(), addr + fn, addr + fn + (2UL << 20));
  alarm(atoi(argv[5]));
  ((void (*)(void))(addr + fn))();
  return 0;
}
