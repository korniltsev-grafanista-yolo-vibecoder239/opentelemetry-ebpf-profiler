// settid PID PROG [ARGS...]: runs PROG as a child with exactly PID
// (clone3 set_tid), waits for it and returns its status. Needs CAP_SYS_ADMIN.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: settid PID PROG [ARGS...]\n"); return 2; }
  pid_t want = atoi(argv[1]);
  struct clone_args ca;
  memset(&ca, 0, sizeof(ca));
  ca.exit_signal = SIGCHLD;
  ca.set_tid = (uint64_t)(uintptr_t)&want;
  ca.set_tid_size = 1;
  long pid = syscall(SYS_clone3, &ca, sizeof(ca));
  if (pid < 0) { fprintf(stderr, "clone3(set_tid=%d): %s\n", want, strerror(errno)); return 1; }
  if (pid == 0) {
    execv(argv[2], &argv[2]);
    perror("execv");
    _exit(127);
  }
  int st;
  waitpid(pid, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
