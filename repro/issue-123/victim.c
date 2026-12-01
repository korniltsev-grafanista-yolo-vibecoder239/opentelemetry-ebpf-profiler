// victim: maps LEAK_PAD extra one-page anonymous regions (alternating
// protections so they do not merge), which makes /proc/PID/maps longer than
// one 4 KiB read; then signals readiness on fd 3 and spins so the profiler
// samples it.
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile unsigned long sink;

__attribute__((noinline)) static void spin(void)
{
	for (;;) {
		for (int i = 0; i < 200000; i++)
			sink += i;
		usleep(200);
	}
}

int main(void)
{
	const char *p = getenv("LEAK_PAD");
	int pad = p ? atoi(p) : 0;
	for (int i = 0; i < pad; i++)
		mmap(0, 4096, (i & 1) ? PROT_READ : PROT_NONE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (write(3, "r", 1) != 1)
		return 1;
	close(3);
	spin();
}
