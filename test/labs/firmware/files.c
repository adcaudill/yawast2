/* fopen for the routers run by ncc (D-Link's DIR-810L and others),
 * preloaded: a file that can't be read, which on the router a driver or
 * another program made, is an empty one. ncc reads such files without
 * looking whether they opened. The name goes to the console. */
void *fopen(const char *name, const char *mode);
int open(const char *name, int flags, ...);
long write(int fd, const void *buf, unsigned long n);
int close(int fd);
void *fopen64(const char *name, const char *mode) {
  void *f = fopen(name, mode);
  if (f || mode[0] != 'r') return f;
  int n = 0, fd = open("/dev/console", 1);
  while (name[n]) n++;
  if (fd >= 0) {
    write(fd, "no file ", 8);
    write(fd, name, n);
    write(fd, "\n", 1);
    close(fd);
  }
  return fopen("/dev/null", mode);
}
