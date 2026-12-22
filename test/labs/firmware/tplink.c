/* TP-Link's flash, for the routers built on Atheros chips (TL-WR841N),
 * preloaded: their httpd reads and writes its settings with two ioctls of a
 * driver that isn't here. A file, /tmp/flash, takes its place. What was
 * never written reads as erased (0xff), but for the MAC address. The
 * factory's downloads (tftp) fail at once, where they'd wait for a server. */
typedef unsigned int u32;
long syscall(long n, ...);
int open(const char *name, int flags, ...);
long lseek(int fd, long at, int how);
long read(int fd, void *b, unsigned long n);
long write(int fd, const void *b, unsigned long n);
int close(int fd);
void _exit(int code);
#define SYS_execve 4011
#define SYS_ioctl 4054
#define FLASH_READ 0x4001b301
#define FLASH_WRITE 0x8001b302
#define MAC 0x1fc00
struct block { u32 at, len; unsigned char *buf; };
int ioctl(int fd, unsigned long cmd, void *arg) {
  struct block *b = arg;
  if (cmd != FLASH_READ && cmd != FLASH_WRITE) return syscall(SYS_ioctl, fd, cmd, arg);
  int f = open("/tmp/flash", 0402, 0600); /* O_RDWR|O_CREAT, as MIPS has it */
  if (f < 0) return -1;
  lseek(f, b->at, 0);
  if (cmd == FLASH_WRITE) {
    write(f, b->buf, b->len);
  } else {
    long n = read(f, b->buf, b->len);
    for (u32 i = n < 0 ? 0 : n; i < b->len; i++) b->buf[i] = 0xff;
    if (b->at == MAC && b->len == 6) {
      static const unsigned char mac[6] = {0x52, 0x54, 0, 0x12, 0x34, 0x56};
      for (int i = 0; i < 6; i++) b->buf[i] = mac[i];
    }
  }
  close(f);
  return 0;
}
int execve(const char *name, char *const *argv, char *const *envp) {
  for (int i = 0; argv && argv[i]; i++) {
    const char *a = argv[i];
    if (a[0] == 't' && a[1] == 'f' && a[2] == 't' && a[3] == 'p') _exit(1);
  }
  return syscall(SYS_execve, name, argv, envp);
}
