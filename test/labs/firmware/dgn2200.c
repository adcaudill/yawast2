/* What NETGEAR's DGN2200 gets from its other programs and its hardware,
 * preloaded: shared memory that another program would have made, the answer
 * that a client is on the LAN (they all are here), and flock, which nvram.c
 * uses and that router's C library lacks. Its libnvram.so reads with
 * _nvram_get. */
long syscall(long n, ...);
#define SYS_ipc 4117 /* MIPS */
#define SHMGET 23
#define IPC_CREAT 01000
int shmget(int key, unsigned long size, int flags) {
  return syscall(SYS_ipc, SHMGET, key, size, flags | IPC_CREAT);
}
int flock(int fd, int how) { return syscall(4143, fd, how); }
char *nvram_get(const char *name);
int nvram_unset(const char *name);
char *_nvram_get(const char *name) { return nvram_get(name); }
int _nvram_unset(const char *name) { return nvram_unset(name); }
int isLanSubnet(const char *ip) { return 1; }
