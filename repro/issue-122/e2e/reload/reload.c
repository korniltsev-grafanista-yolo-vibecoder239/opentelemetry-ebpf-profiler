/* Plugin hot reload for the issue 122 check:
 *   reload LIB V1 V2 SECS
 * copies V1 to LIB, dlopens it and burns SECS in its burn(), dlcloses it,
 * replaces LIB with a fresh copy of V2 (unlink + create, so ext4 hands the new
 * file the inode number V1 just freed), dlopens it again and burns SECS. The
 * new copy gets a new mtime, so this does not depend on preserved mtimes. */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void copy(const char *src, const char *dst)
{
	char buf[65536];
	ssize_t n;
	int in = open(src, O_RDONLY), out;
	if (in < 0) { perror(src); exit(1); }
	unlink(dst);
	out = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0755);
	if (out < 0) { perror(dst); exit(1); }
	while ((n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n) { perror("write"); exit(1); }
	close(in);
	close(out);
}

static void show(const char *lib, const char *what)
{
	char line[512];
	struct stat st;
	struct timespec ts;
	FILE *f = fopen("/proc/self/maps", "r");
	stat(lib, &st);
	clock_gettime(CLOCK_REALTIME, &ts);
	printf("RELOAD %s pid=%d ino=%lu size=%ld ts=%lld%09ld\n", what, getpid(),
	       (unsigned long)st.st_ino, (long)st.st_size, (long long)ts.tv_sec, ts.tv_nsec);
	while (f && fgets(line, sizeof(line), f))
		if (strstr(line, lib) && strstr(line, "r-xp"))
			printf("  %s", line);
	if (f) fclose(f);
	fflush(stdout);
}

static void run(const char *lib, const char *src, int secs, const char *what)
{
	void *h;
	unsigned long (*burn)(int);
	copy(src, lib);
	h = dlopen(lib, RTLD_NOW);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); exit(1); }
	burn = (unsigned long (*)(int))dlsym(h, "burn");
	show(lib, what);
	printf("  result %lu\n", burn(secs));
	fflush(stdout);
	dlclose(h);
}

int main(int argc, char **argv)
{
	if (argc < 5) { fprintf(stderr, "usage: reload LIB V1 V2 SECS\n"); return 2; }
	run(argv[1], argv[2], atoi(argv[4]), "v1");
	run(argv[1], argv[3], atoi(argv[4]), "v2");
	return 0;
}
