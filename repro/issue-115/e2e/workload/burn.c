// burn is a native (non-interpreter) CPU burner: about 50% duty for argv[1] seconds.
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

volatile unsigned long sink;

__attribute__((noinline)) static void native_leaf(double d) {
  double end = now() + d;
  while (now() < end)
    for (unsigned long i = 0; i < 1000; i++)
      sink += i * i;
}

int main(int argc, char **argv) {
  double end = now() + (argc > 1 ? atof(argv[1]) : 10);
  while (now() < end) {
    native_leaf(0.01);
    usleep(10000);
  }
  return 0;
}
