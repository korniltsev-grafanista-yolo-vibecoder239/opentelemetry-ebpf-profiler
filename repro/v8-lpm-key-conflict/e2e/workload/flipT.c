// Target library whose executable segment is mapped over the flipped range.
// flipT_spin is position independent and self-contained so the same bytes can
// run from an anonymous copy and from the file mapping.
__attribute__((noinline, used)) unsigned long flipT_spin(unsigned long n)
{
  unsigned long x = n;
  for (unsigned long i = 0; i < n; i++)
    __asm__ volatile("" : "+r"(x) : : "memory");
  return x;
}
// Pad .text to more than 4 pages so a 4-page window starting at file offset
// 0x1000 is entirely executable code of this library.
__asm__(".text\n.globl flipT_pad\nflipT_pad:\n.fill 20480,1,0xcc\n");
