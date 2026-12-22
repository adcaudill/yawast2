/* A stand-in for System V message queues, which OpenWrt's kernel leaves out,
 * preloaded for the Tenda: its web server posts messages to a program that
 * drives the hardware (netctrl, which isn't run), and tries for 30 seconds
 * when it can't. Messages are taken, and go nowhere. */
int msgget(int key, int flags) { return 1; }
int msgsnd(int id, const void *msg, unsigned long size, int flags) { return 0; }
int msgctl(int id, int cmd, void *buf) { return 0; }
