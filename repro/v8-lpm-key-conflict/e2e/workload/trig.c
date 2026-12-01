// Trigger library: executing a fresh mapping of this page is an unknown PC for
// the profiler and makes eBPF request a resync of the PID.
__attribute__((noinline, used)) unsigned long trig_spin(unsigned long n)
{
  unsigned long x = n;
  for (unsigned long i = 0; i < n; i++)
    __asm__ volatile("" : "+r"(x) : : "memory");
  return x;
}
__asm__(".text\n.fill 8192,1,0xcc\n");  // trig_spin lands after this padding; flip.c maps 4 pages
