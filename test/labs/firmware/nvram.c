/* A stand-in for the NVRAM of Broadcom's routers, which the firmware reaches
 * through libnvram.so and /dev/nvram: preloaded, it answers libnvram's own
 * primitives from a file shared by every process, filled at first with the
 * firmware's defaults (libnvram's router_defaults), then /lab/nvram's
 * name=value lines. Built without a C library: the firmware's own uClibc
 * supplies the few functions used here. */
typedef unsigned long size_t_;
extern int open(const char *, int, ...), close(int), ftruncate(int, long), flock(int, int);
extern long read(int, void *, size_t_), lseek(int, long, int);
extern void *mmap(void *, size_t_, int, int, int, long);
extern size_t_ strlen(const char *);
extern int strncmp(const char *, const char *, size_t_);
extern void *memcpy(void *, const void *, size_t_);

struct tuple { char *name, *value; struct tuple *next; };
extern struct tuple router_defaults[] __attribute__((weak));

#ifdef __mips__
#define O_CREAT_ 0x100
#else
#define O_CREAT_ 0100
#endif
#define SIZE (1 << 20)
static char *store; /* name=value strings, each ended by a zero; a dead one starts with 1 */
static int fd = -1;

static char *find(const char *name) {
  size_t_ n = strlen(name);
  char *p;
  for (p = store; *p; p += strlen(p) + 1)
    if (!strncmp(p, name, n) && p[n] == '=') return p + n + 1;
  return 0;
}

/* Values never move, since callers keep the pointers nvram_get returns. */
static int put(const char *name, const char *value) {
  size_t_ n = strlen(name), v = strlen(value);
  char *p = find(name), *q;
  if (p && strlen(p) == v) { memcpy(p, value, v); return 0; }
  for (q = store; *q; q += strlen(q) + 1) ;
  if (q + n + v + 3 > store + SIZE) return -1;
  memcpy(q + n + 1, value, v + 1);
  q[n] = '=';
  memcpy(q, name, n);
  if (p) p[-(long)n - 1] = 1;
  return 0;
}

static int ready(void) {
  static char buf[1 << 16];
  struct tuple *t;
  long n, i, s, e;
  int c;
  if (store) return 1;
  fd = open("/tmp/lab-nvram", 02 | O_CREAT_, 0666);
  if (fd < 0) return 0;
  flock(fd, 2);
  n = lseek(fd, 0, 2);
  if (!n) ftruncate(fd, SIZE);
  store = mmap(0, SIZE, 3, 1, fd, 0);
  if (store == (char *)-1) { store = 0; flock(fd, 8); return 0; }
  if (!n) {
    if (router_defaults)
      for (t = router_defaults; t->name; t++) put(t->name, t->value ? t->value : "");
    c = open("/lab/nvram", 0);
    if (c >= 0) {
      n = read(c, buf, sizeof buf - 1);
      close(c);
      for (s = i = 0, e = -1; i < n; i++) {
        if (buf[i] == '=' && e < 0) e = i;
        if (buf[i] == '\n') {
          buf[i] = 0;
          if (e > s) { buf[e] = 0; put(buf + s, buf + e + 1); }
          s = i + 1; e = -1;
        }
      }
    }
  }
  flock(fd, 8);
  return 1;
}

int nvram_init(void *unused) { return ready() ? 0 : -1; }
int nvram_commit(void) { return 0; }
char *nvram_get(const char *name) { return name && ready() ? find(name) : 0; }

int nvram_set(const char *name, const char *value) {
  int r;
  if (!name || !ready()) return -1;
  flock(fd, 2); r = put(name, value ? value : ""); flock(fd, 8);
  return r;
}

int nvram_unset(const char *name) {
  char *p;
  if (!name || !ready()) return -1;
  p = find(name);
  if (p) p[-(long)strlen(name) - 1] = 1;
  return 0;
}

int nvram_getall(char *out, int count) {
  char *p, *o = out;
  size_t_ n;
  if (!ready()) return -1;
  for (p = store; *p; p += n) {
    n = strlen(p) + 1;
    if (*p == 1) continue;
    if (o + n + 1 > out + count) break;
    memcpy(o, p, n);
    o += n;
  }
  *o = 0;
  return 0;
}

/* The same, by the names Tenda's libCfm.so gives them. */
int bcm_nvram_init(void *unused) { return nvram_init(unused); }
int bcm_nvram_commit(void) { return 0; }
char *bcm_nvram_get(const char *name) { return nvram_get(name); }
int bcm_nvram_set(const char *name, const char *value) { return nvram_set(name, value); }
int bcm_nvram_unset(const char *name) { return nvram_unset(name); }
int bcm_nvram_getall(char *out, int count) { return nvram_getall(out, count); }
