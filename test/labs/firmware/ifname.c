/* Renames the network card, for firmware with no program that can (the
 * DNS-320's 2.00): LD_PRELOAD=/lab/ifname.so IFNAME=egiga0 true */
int socket(int domain, int type, int protocol);
int ioctl(int fd, unsigned long request, ...);
char *getenv(const char *name);
__attribute__((constructor)) static void rename_card(void) {
  char r[40] = "eth0";
  char *to = getenv("IFNAME");
  for (int i = 0; to && to[i] && i < 15; i++) r[16 + i] = to[i];
  if (to) ioctl(socket(2, 2, 0), 0x8923 /* SIOCSIFNAME */, r);
}
