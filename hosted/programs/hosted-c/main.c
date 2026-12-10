/*
 * A C program on the hosted ABI (silica.h): files, a directory listing,
 * threads and a futex, the clock. Run by hostedcheck with the directory it
 * works in ("work") and one it may only read ("ro"); once it has said so
 * (the file "ready"), the parent takes "work" away, and every later use of
 * it fails with -SILICA_EACCES.
 */
#include <silica.h>

/* Declared directly (not in silica.h) solely to attack-test that the Hermit
 * PAL ioctl stub rejects non-FIONBIO opcodes and non-socket fds with -ENOSYS. */
extern int sys_ioctl(int fd, int cmd, void *arg);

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

#define PIPE_TOTAL (40 * 1024)

static void pipe_producer(uintptr_t arg) {
    int wfd = (int)arg;
    uint8_t chunk[2048];
    size_t sent = 0;
    while (sent < PIPE_TOTAL) {
        size_t n = PIPE_TOTAL - sent;
        if (n > sizeof chunk)
            n = sizeof chunk;
        for (size_t i = 0; i < n; i++)
            chunk[i] = (uint8_t)(((sent + i) * 53 + 7) & 0xff);
        intptr_t w = silica_write(wfd, chunk, n);
        if (w <= 0)
            break;
        sent += (size_t)w;
    }
    silica_close(wfd);
}

static int run_child_mode(const char *child_mode) {
    if (same(child_mode, "1", 2)) {
        /* Attack test: child has NO launcher= capability -> must fail -SILICA_EACCES. */
        int sp_rc = silica_spawn("/ro/readme.txt", "grandchild", "", 22, NULL, 0, NULL, NULL);
        if (sp_rc != -SILICA_EACCES)
            return 11;
        /* Attack test: child only has read-only `ro` -> writing must fail -SILICA_EACCES. */
        int wr_rc = silica_open("/ro/evil.txt", SILICA_O_WRITE | SILICA_O_CREATE);
        if (wr_rc != -SILICA_EACCES)
            return 12;
        /* Attack test: zero ambient inheritance -> parent's `work` dir is unreachable. */
        int wk_rc = silica_open("/work/given.txt", SILICA_O_READ);
        if (wk_rc != -SILICA_ENOENT)
            return 13;
        /* Functional: child reads from its explicit read-only `ro` grant. */
        char rbuf[32];
        int rfd = silica_open("/ro/readme.txt", SILICA_O_READ);
        intptr_t rn = rfd >= 0 ? silica_read(rfd, rbuf, sizeof rbuf) : -1;
        if (rfd >= 0)
            silica_close(rfd);
        if (rn != 10 || !same(rbuf, "read only\n", 10))
            return 14;
        /* Functional: write exact message to shared-memory stdout ring (fd 1). */
        const char msg[] = "hello from capability-scoped child\n";
        size_t len = sizeof(msg) - 1;
        if (silica_write(1, msg, len) != (intptr_t)len)
            return 15;
        return 42;
    }
    if (same(child_mode, "spin", 5)) {
        const char ready_msg[] = "spinning\n";
        (void)silica_write(1, ready_msg, sizeof(ready_msg) - 1);
        for (;;)
            silica_sleep_ns(5 * 1000 * 1000);
    }
    if (same(child_mode, "unpriv", 7)) {
        /* Attack test: launcher capability lacks scope::PROC_SPAWN -> PermissionDenied (-EACCES). */
        int rc = silica_spawn("/bin/hosted-c", "denied", "child_mode=1", 22, NULL, 0, NULL, NULL);
        return rc == -SILICA_EACCES ? 0 : 16;
    }
    return 17;
}

int main(int argc, char **argv, char **envp) {
    (void)argc;
    (void)argv;
    (void)envp;
    const char *child_mode = silica_option("child_mode");
    if (child_mode)
        return run_child_mode(child_mode);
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
    check("no absolute path escapes its directory", silica_open("/work/../ro/readme.txt", SILICA_O_READ) == -SILICA_EACCES);
    check("it cannot write what it may only read", silica_open("/ro/x", SILICA_O_WRITE | SILICA_O_CREATE) == -SILICA_EACCES);

    /* Attack: sys_ioctl rejects non-FIONBIO opcodes and non-socket fds with -ENOSYS. */
    int ioctl_arg = 1;
    int ioctl_rc = sys_ioctl(1, 0x5401, &ioctl_arg);
    check("sys_ioctl rejects non-FIONBIO opcode with -ENOSYS", ioctl_rc == -SILICA_ENOSYS);
    if (ioctl_rc != -SILICA_ENOSYS)
        got(ioctl_rc);
    ioctl_rc = sys_ioctl(1, (int)0x8008667eu, &ioctl_arg);
    check("sys_ioctl rejects FIONBIO on non-socket fd with -ENOSYS", ioctl_rc == -SILICA_ENOSYS);
    if (ioctl_rc != -SILICA_ENOSYS)
        got(ioctl_rc);

    /* Attack: silica_rename cannot escape granted directory or cross grants. */
    int ren_rc = silica_rename("out.txt", "../escape");
    check("silica_rename rejects .. escape with -EACCES", ren_rc == -SILICA_EACCES);
    if (ren_rc != -SILICA_EACCES)
        got(ren_rc);
    ren_rc = silica_rename("/work/out.txt", "/work/../ro/escape");
    check("silica_rename rejects /work/../ro escape with -EACCES", ren_rc == -SILICA_EACCES);
    if (ren_rc != -SILICA_EACCES)
        got(ren_rc);
    ren_rc = silica_rename("/work/out.txt", "/etc/escape");
    check("silica_rename rejects ungranted root with -EACCES", ren_rc == -SILICA_EACCES);
    if (ren_rc != -SILICA_EACCES)
        got(ren_rc);
    ren_rc = silica_rename("/work/out.txt", "/ro/escape");
    check("silica_rename rejects cross-grant move with -EXDEV", ren_rc == -SILICA_EXDEV);
    if (ren_rc != -SILICA_EXDEV)
        got(ren_rc);
    ren_rc = silica_rename("/ro/readme.txt", "/ro/renamed.txt");
    check("silica_rename rejects rename inside read-only grant with -EACCES", ren_rc == -SILICA_EACCES);
    if (ren_rc != -SILICA_EACCES)
        got(ren_rc);

    /* Attack: silica_truncate on read-only granted directory file fails -EACCES. */
    int ro_fd = silica_open("/ro/readme.txt", SILICA_O_READ);
    int tr_ro = ro_fd >= 0 ? silica_truncate(ro_fd, 0) : -1;
    check("silica_truncate on read-only grant file fails -EACCES", ro_fd >= 0 && tr_ro == -SILICA_EACCES);
    if (tr_ro != -SILICA_EACCES)
        got(tr_ro);
    if (ro_fd >= 0)
        silica_close(ro_fd);

    /* Functional: silica_rename within work (same directory and across subdirectories). */
    check("silica_rename renames inside work", silica_rename("out.txt", "renamed.txt") == 0);
    check("old name is gone after silica_rename", silica_stat("out.txt", &st) == -SILICA_ENOENT);
    check("silica_mkdir for cross-subdir rename", silica_mkdir("mvdir") == 0);
    check("silica_rename moves into subdirectory", silica_rename("renamed.txt", "mvdir/moved.txt") == 0);
    fd = silica_open("mvdir/moved.txt", SILICA_O_READ);
    n = fd >= 0 ? silica_read(fd, buf, sizeof buf) : -1;
    check("moved file keeps its bytes", n == 6 && same(buf, "from C", 6));
    if (fd >= 0)
        silica_close(fd);
    check("silica_rename moves back from subdirectory", silica_rename("mvdir/moved.txt", "out.txt") == 0);
    check("cleanup mvdir", silica_remove("mvdir") == 0);

    /* Functional: silica_truncate shrink and extend with zeros. */
    fd = silica_open("trunc.txt", SILICA_O_READ_WRITE | SILICA_O_CREATE | SILICA_O_TRUNCATE);
    check("truncate test write", fd >= 0 && silica_write(fd, "hello world", 11) == 11);
    check("silica_truncate shrinks file", fd >= 0 && silica_truncate(fd, 5) == 0);
    check("shrunk size is 5", silica_stat("trunc.txt", &st) == 0 && st.size == 5);
    check("silica_truncate extends file", fd >= 0 && silica_truncate(fd, 12) == 0);
    check("extended size is 12", silica_stat("trunc.txt", &st) == 0 && st.size == 12);
    check("seek to 0 after truncate", fd >= 0 && silica_seek(fd, 0, SILICA_SEEK_SET) == 0);
    n = fd >= 0 ? silica_read(fd, buf, 16) : -1;
    int zeros_ok = (n == 12) && same(buf, "hello", 5);
    for (int i = 5; zeros_ok && i < 12; i++)
        if (buf[i] != 0)
            zeros_ok = 0;
    check("silica_truncate extension reads as zeros", zeros_ok);
    if (fd >= 0)
        silica_close(fd);
    check("cleanup trunc.txt", silica_remove("trunc.txt") == 0);

    /* Functional: 64 KiB+ bulk read/write round-trip via lent Frame (read_frame/write_frame). */
    const size_t bulk_base = 80 * 1024;
    const size_t bulk_extra = 5000;
    const size_t bulk_total = bulk_base + bulk_extra;
    uint8_t *wbuf = (uint8_t *)silica_alloc(bulk_total, 16);
    uint8_t *rbuf = (uint8_t *)silica_alloc(bulk_total, 16);
    if (wbuf && rbuf) {
        for (size_t i = 0; i < bulk_total; i++)
            wbuf[i] = (uint8_t)(((i * 131 + 17) ^ (i >> 8)) & 0xff);
        fd = silica_open("bulk.bin", SILICA_O_READ_WRITE | SILICA_O_CREATE | SILICA_O_TRUNCATE);
        intptr_t bw = fd >= 0 ? silica_write(fd, wbuf, bulk_base) : -1;
        int64_t pos_after = fd >= 0 ? silica_seek(fd, 0, SILICA_SEEK_CUR) : -1;
        check("bulk 80 KiB write_frame succeeds with exact pos", bw == (intptr_t)bulk_base && pos_after == (int64_t)bulk_base);
        if (fd >= 0)
            silica_close(fd);
        fd = silica_open("bulk.bin", SILICA_O_WRITE | SILICA_O_APPEND);
        intptr_t aw = fd >= 0 ? silica_write(fd, wbuf + bulk_base, bulk_extra) : -1;
        check("bulk O_APPEND write_frame appends exact bytes", aw == (intptr_t)bulk_extra);
        if (fd >= 0)
            silica_close(fd);
        fd = silica_open("bulk.bin", SILICA_O_READ);
        size_t got_total = 0;
        while (fd >= 0 && got_total < bulk_total) {
            intptr_t br = silica_read(fd, rbuf + got_total, bulk_total - got_total);
            if (br <= 0)
                break;
            got_total += (size_t)br;
        }
        int bulk_match = (got_total == bulk_total);
        for (size_t i = 0; bulk_match && i < bulk_total; i++)
            if (rbuf[i] != wbuf[i])
                bulk_match = 0;
        check("bulk 85 KiB read_frame matches byte-for-byte", bulk_match);
        if (fd >= 0)
            silica_close(fd);
        silica_remove("bulk.bin");
    } else {
        check("allocate bulk test buffers", 0);
    }
    if (wbuf)
        silica_free(wbuf, bulk_total, 16);
    if (rbuf)
        silica_free(rbuf, bulk_total, 16);

    /* Functional: silica_pipe producer/consumer across threads with EOF and -EPIPE. */
    int pfd[2] = {-1, -1};
    check("silica_pipe creates pipe", silica_pipe(pfd) == 0 && pfd[0] >= 0 && pfd[1] >= 0);
    uint32_t pt = silica_thread_start(pipe_producer, (uintptr_t)pfd[1], 64 * 1024);
    uint8_t pbuf[1024];
    size_t prcvd = 0;
    int pipe_ok = (pt != 0);
    for (;;) {
        intptr_t pn = silica_read(pfd[0], pbuf, sizeof pbuf);
        if (pn == 0)
            break;
        if (pn < 0) {
            pipe_ok = 0;
            break;
        }
        for (intptr_t i = 0; i < pn; i++) {
            uint8_t expect = (uint8_t)(((prcvd + (size_t)i) * 53 + 7) & 0xff);
            if (pbuf[i] != expect)
                pipe_ok = 0;
        }
        prcvd += (size_t)pn;
    }
    silica_thread_join(pt);
    silica_close(pfd[0]);
    check("silica_pipe streams 40 KiB across threads and hits EOF on close", pipe_ok && prcvd == PIPE_TOTAL);

    int pfd2[2] = {-1, -1};
    check("second silica_pipe", silica_pipe(pfd2) == 0);
    silica_close(pfd2[0]);
    intptr_t ep = silica_write(pfd2[1], "x", 1);
    check("silica_pipe write after read close fails -EPIPE", ep == -SILICA_EPIPE);
    if (ep != -SILICA_EPIPE)
        got(ep);
    silica_close(pfd2[1]);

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

    /* Attack tests: silica_spawn rejects ungranted paths, escape paths, and over-cap memory_bits. */
    int bad_sp = silica_spawn("/etc/nope", "bad", "", 22, NULL, 0, NULL, NULL);
    check("silica_spawn rejects ungranted path with -EACCES", bad_sp == -SILICA_EACCES);
    if (bad_sp != -SILICA_EACCES)
        got(bad_sp);
    bad_sp = silica_spawn("/bin/../ro/readme.txt", "escape", "", 22, NULL, 0, NULL, NULL);
    check("silica_spawn rejects .. escape path with -EACCES", bad_sp == -SILICA_EACCES);
    if (bad_sp != -SILICA_EACCES)
        got(bad_sp);
    bad_sp = silica_spawn("/bin/hosted-c", "huge", "child_mode=1", 28, NULL, 0, NULL, NULL);
    check("silica_spawn rejects memory_bits above launcher ceiling with -ENOMEM", bad_sp == -SILICA_ENOMEM);
    if (bad_sp != -SILICA_ENOMEM)
        got(bad_sp);

    /* Functional + child attack tests: spawn child with ONLY read-only `ro` dir and stdout pipe. */
    int ro_dir = silica_open("/ro", SILICA_O_READ | SILICA_O_DIRECTORY);
    int child_out = -1;
    int child_pid = ro_dir >= 0
        ? silica_spawn("/bin/hosted-c", "child", "child_mode=1", 22, &ro_dir, 1, &child_out, NULL)
        : -1;
    if (ro_dir >= 0)
        silica_close(ro_dir);
    check("silica_spawn starts child with stdout pipe", child_pid > 0 && child_out >= 0);
    if (child_pid <= 0)
        got(child_pid);

    char child_buf[128];
    size_t child_got = 0;
    int child_read_ok = (child_pid > 0 && child_out >= 0);
    while (child_read_ok && child_got < sizeof child_buf) {
        intptr_t cn = silica_read(child_out, child_buf + child_got, sizeof child_buf - child_got);
        if (cn == 0)
            break;
        if (cn < 0) {
            child_read_ok = 0;
            break;
        }
        child_got += (size_t)cn;
    }
    if (child_out >= 0)
        silica_close(child_out);
    const char expect_out[] = "hello from capability-scoped child\n";
    size_t expect_len = sizeof(expect_out) - 1;
    check(
        "parent reads exact child stdout over shared-memory ring until EOF",
        child_read_ok && child_got == expect_len && same(child_buf, expect_out, (long)expect_len)
    );

    int64_t child_status = -1;
    int child_faulted = -1;
    int wait_rc = child_pid > 0 ? silica_wait(child_pid, &child_status, &child_faulted) : -1;
    check(
        "silica_wait reaps child with status 42 and faulted 0",
        wait_rc == 0 && child_status == 42 && child_faulted == 0
    );
    if (wait_rc != 0)
        got(wait_rc);
    else if (child_status != 42 || child_faulted != 0)
        got((long)child_status);

    /* O(1) kill + Untyped memory reclamation test: 5 sequential 4 MiB runaway children (20 MiB > free budget if leaked). */
    int kill_all_ok = 1;
    for (int iter = 0; iter < 5; iter++) {
        int spin_out = -1;
        int spin_pid = silica_spawn("/bin/hosted-c", "runaway", "child_mode=spin", 22, NULL, 0, &spin_out, NULL);
        if (spin_pid <= 0 || spin_out < 0) {
            got(spin_pid);
            kill_all_ok = 0;
            if (spin_out >= 0)
                silica_close(spin_out);
            break;
        }
        /* Wait until runaway child announces it is running over stdout pipe. */
        char sbuf[32];
        size_t sgot = 0;
        while (sgot < 9) {
            intptr_t sn = silica_read(spin_out, sbuf + sgot, sizeof sbuf - sgot);
            if (sn <= 0) {
                kill_all_ok = 0;
                break;
            }
            sgot += (size_t)sn;
        }
        if (!same(sbuf, "spinning\n", 9))
            kill_all_ok = 0;
        int krc = silica_kill(spin_pid);
        if (krc != 0) {
            got(krc);
            kill_all_ok = 0;
        }
        /* Launcher closes stdout ring on kill -> parent drains cleanly to EOF. */
        for (;;) {
            intptr_t sn = silica_read(spin_out, sbuf, sizeof sbuf);
            if (sn <= 0) {
                if (sn < 0)
                    kill_all_ok = 0;
                break;
            }
        }
        silica_close(spin_out);
        int64_t kstatus = 0;
        int kfaulted = -1;
        int kwrc = silica_wait(spin_pid, &kstatus, &kfaulted);
        if (kwrc != 0 || kstatus == 0 || kfaulted != 0) {
            got(kwrc != 0 ? kwrc : (long)kstatus);
            kill_all_ok = 0;
            break;
        }
    }
    check("silica_kill terminates runaway children in O(1) and reclaims memory", kill_all_ok);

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
