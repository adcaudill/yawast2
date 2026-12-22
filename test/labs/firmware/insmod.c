/* insmod for MIPS, where a firmware's own is too old for the
 * kernel's modules: finit_module(2) for each file named, without a C
 * library. */
static long call(long n, long a, long b, long c) {
  register long v0 asm("$2") = n, a0 asm("$4") = a, a1 asm("$5") = b, a2 asm("$6") = c, a3 asm("$7");
  asm volatile("syscall" : "+r"(v0), "=r"(a3) : "r"(a0), "r"(a1), "r"(a2)
               : "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "hi", "lo", "memory");
  return a3 ? -1 : v0;
}
void run(long *sp) {
  char **argv = (char **)(sp + 1);
  int bad = 0;
  while (*++argv) {
    long fd = call(4005, (long)*argv, 0, 0);
    if (fd < 0 || call(4348, fd, (long)"", 0) < 0) bad = 1;
  }
  call(4001, bad, 0, 0);
}
asm(".globl __start\n__start:\n.set noreorder\nmove $4,$29\nmove $16,$29\nli $8,-8\nand $29,$29,$8\naddiu $29,$29,-32\njal run\nnop\n.set reorder\n");
