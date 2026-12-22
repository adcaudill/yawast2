/* A stand-in for the DIR-866L's libm, one of two files in its squashfs that
 * no unpacker here can read: its pages use pow alone, for whole powers. */
double pow(double x, double y) {
  double r = 1;
  int n = (int)y, i;
  for (i = n < 0 ? -n : n; i; i--) r *= x;
  return n < 0 ? 1 / r : r;
}
