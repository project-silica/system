/*
 * A C program on the hosted ABI (silica.h): files, a directory listing,
 * threads and a futex, the clock. Run by hostedcheck with the directory it
 * works in ("work") and one it may only read ("ro"); once it has said so
 * (the file "ready"), the parent takes "work" away, and every later use of
 * it fails with -SILICA_EACCES.
 */
#include <silica.h>

static void say(const char *s) {
    silica_write(1, s, __builtin_strlen(s));
}

static int failed;

static void check(const char *what, int ok) {
    say(ok ? "hosted-c: ok: " : "hosted-c: FAILED: ");
    say(what);
    say("\n");
    if (!ok)
        failed = 1;
}

/* What a call returned, when a check of it failed. */
static void got(long v) {
    char b[24];
    int i = 23;
    int neg = v < 0;
    unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
    b[i] = 0;
    do {
        b[--i] = '0' + u % 10;
        u /= 10;
    } while (u);
    if (neg)
        b[--i] = '-';
    say("hosted-c: it returned ");
    say(b + i);
    say("\n");
}

static int same(const char *a, const char *b, long n) {
    for (long i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static uint32_t counter;
static uint32_t lock_word;

static void lock(void) {
    while (__atomic_exchange_n(&lock_word, 1, __ATOMIC_ACQUIRE))
        silica_futex_wait(&lock_word, 1, -1);
}

static void unlock(void) {
    __atomic_store_n(&lock_word, 0, __ATOMIC_RELEASE);
    silica_futex_wake(&lock_word, 1);
}

static void work(uintptr_t n) {
    for (uintptr_t i = 0; i < 1000 * n; i++) {
        lock();
        counter++;
        unlock();
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc;
    (void)argv;
    (void)envp;
    char buf[64];
    const char *mode = silica_option("mode");
    check("its options", mode && same(mode, "c", 2));

    int fd = silica_open("given.txt", SILICA_O_READ);
    intptr_t n = fd >= 0 ? silica_read(fd, buf, sizeof buf) : -1;
    check("it reads a file it was given", n == 20 && same(buf, "given by the parent\n", 20));
    silica_close(fd);

    fd = silica_open("out.txt", SILICA_O_WRITE | SILICA_O_CREATE | SILICA_O_TRUNCATE);
    check("it writes a file", fd >= 0 && silica_write(fd, "from C", 6) == 6);
    silica_close(fd);
    struct silica_stat st;
    check("its size", silica_stat("out.txt", &st) == 0 && st.size == 6 && !st.directory);

    check("it makes a directory", silica_mkdir("dir") == 0);
    int d = silica_open(".", SILICA_O_READ | SILICA_O_DIRECTORY);
    struct silica_entry e;
    int entries = 0, dirs = 0;
    while (d >= 0 && silica_next_entry(d, &e) == 1) {
        entries++;
        dirs += e.directory;
    }
    silica_close(d);
    check("it lists its directory", entries == 3 && dirs == 1);
    check("it removes the directory", silica_remove("dir") == 0);

    check("no path leads above its directory", silica_open("../given.txt", SILICA_O_READ) == -SILICA_EACCES);
    check("it cannot write what it may only read", silica_open("/ro/x", SILICA_O_WRITE | SILICA_O_CREATE) == -SILICA_EACCES);

    uint32_t t[3];
    for (int i = 0; i < 3; i++)
        t[i] = silica_thread_start(work, (uintptr_t)(i + 1), 64 * 1024);
    for (int i = 0; i < 3; i++)
        silica_thread_join(t[i]);
    check("three threads count under a futex lock", t[0] && t[1] && t[2] && counter == 6000);

    uint64_t before = silica_clock_ns();
    silica_sleep_ns(10 * 1000 * 1000);
    check("it sleeps", silica_clock_ns() - before >= 10 * 1000 * 1000);
    uint32_t word = 0;
    int w = silica_futex_wait(&word, 0, 1000 * 1000);
    check("a futex wait with a time limit ends", w == -SILICA_ETIMEDOUT);
    if (w != -SILICA_ETIMEDOUT)
        got(w);

    fd = silica_open("ready", SILICA_O_WRITE | SILICA_O_CREATE);
    silica_close(fd);
    say("hosted-c: waiting for its directory to be taken away\n");
    int r;
    while ((r = silica_stat("given.txt", &st)) == 0)
        silica_sleep_ns(2 * 1000 * 1000);
    check("once its directory is taken away, using it fails with EACCES", r == -SILICA_EACCES);
    if (r != -SILICA_EACCES)
        got(r);
    r = silica_open("out.txt", SILICA_O_READ);
    check("opening there fails too", r == -SILICA_EACCES);
    if (r != -SILICA_EACCES)
        got(r);
    if (!failed)
        say("hosted-c: all passed\n");
    return failed;
}
