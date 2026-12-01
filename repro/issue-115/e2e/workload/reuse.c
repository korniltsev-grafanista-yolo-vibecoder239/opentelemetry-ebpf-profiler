// reuse runs program A, reaps it and immediately starts program B on the same
// PID with clone3(set_tid). Needs CAP_SYS_ADMIN (run as root).
//
//   reuse A [args...] -- B [args...]
//
// Prints "A <pid> <start_ns>", "EXIT <pid> <ns>" and "B <pid> <start_ns>" to stderr.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static pid_t spawn(char **argv, pid_t want) {
  struct clone_args ca;
  memset(&ca, 0, sizeof(ca));
  ca.exit_signal = SIGCHLD;
  pid_t tid = want;
  if (want > 0) {
    ca.set_tid = (uint64_t)(uintptr_t)&tid;
    ca.set_tid_size = 1;
  }
  long pid = syscall(SYS_clone3, &ca, sizeof(ca));
  if (pid < 0 && errno == EEXIST && want > 0)
    return -1;
  if (pid < 0) {
    fprintf(stderr, "clone3(set_tid=%d): %s\n", want, strerror(errno));
    exit(1);
  }
  if (pid == 0) {
    execv(argv[0], argv);
    perror("execv");
    _exit(127);
  }
  return (pid_t)pid;
}

int main(int argc, char **argv) {
  int sep = 0;
  for (int i = 1; i < argc; i++)
    if (strcmp(argv[i], "--") == 0) { sep = i; break; }
  if (sep < 2 || sep == argc - 1) {
    fprintf(stderr, "usage: reuse A [args...] -- B [args...]\n");
    return 2;
  }
  argv[sep] = NULL;
  pid_t a = spawn(&argv[1], 0);
  fprintf(stderr, "A %d %lld\n", a, now_ns());
  int st;
  if (waitpid(a, &st, 0) != a) { perror("waitpid"); return 1; }
  fprintf(stderr, "EXIT %d %lld\n", a, now_ns());
  // The kernel frees the PID once the task is reaped; retry briefly on EEXIST.
  pid_t b = -1;
  for (int i = 0; i < 1000 && b < 0; i++) {
    b = spawn(&argv[sep + 1], a);
    if (b < 0)
      usleep(100);
  }
  if (b < 0) {
    fprintf(stderr, "PID %d stayed busy\n", a);
    return 1;
  }
  fprintf(stderr, "B %d %lld\n", b, now_ns());
  waitpid(b, &st, 0);
  return 0;
}
