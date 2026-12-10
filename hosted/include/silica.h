/*
 * silica.h: the hosted ABI for C programs (libsilica.a).
 *
 * A program links libsilica.a and defines
 *     int main(int argc, char **argv, char **envp);
 * argv holds its name; envp its options ("key=value"). What main returns is
 * its exit status.
 *
 * A program reaches only what its parent gave it. Paths name things in the
 * directories it was granted: "/<name>/a/b" in the directory granted as
 * <name>, "a/b" in the first one, "/" the list of names. ".." never leaves a
 * granted directory. Standard output and error (descriptors 1 and 2) are the
 * program's log; standard input (0) has nothing to read.
 *
 * Functions that can fail return the error negated (SILICA_E*). A call
 * through a capability the parent revoked fails with -SILICA_EACCES.
 */
#ifndef SILICA_H
#define SILICA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Errors (Linux's numbers). */
#define SILICA_EPERM 1
#define SILICA_ENOENT 2
#define SILICA_EIO 5
#define SILICA_EBADF 9
#define SILICA_EAGAIN 11
#define SILICA_ENOMEM 12
#define SILICA_EACCES 13
#define SILICA_EFAULT 14
#define SILICA_EEXIST 17
#define SILICA_EXDEV 18
#define SILICA_ENOTDIR 20
#define SILICA_EISDIR 21
#define SILICA_EINVAL 22
#define SILICA_EMFILE 24
#define SILICA_ENOSPC 28
#define SILICA_EROFS 30
#define SILICA_EPIPE 32
#define SILICA_ERANGE 34
#define SILICA_ENOSYS 38
#define SILICA_ENOTEMPTY 39
#define SILICA_ETIMEDOUT 110

/* silica_open flags. */
#define SILICA_O_READ 0
#define SILICA_O_WRITE 1
#define SILICA_O_READ_WRITE 2
#define SILICA_O_CREATE 0100
#define SILICA_O_EXCLUSIVE 0200
#define SILICA_O_TRUNCATE 01000
#define SILICA_O_APPEND 02000
#define SILICA_O_DIRECTORY 0200000

/* silica_seek whence. */
#define SILICA_SEEK_SET 0
#define SILICA_SEEK_CUR 1
#define SILICA_SEEK_END 2

struct silica_stat {
    uint64_t id;
    uint64_t size;
    uint64_t modified_ns;
    int directory;
};

struct silica_entry {
    uint64_t id;
    int directory;
    char name[256];
};

/* Files and directories. */
int silica_open(const char *path, int flags);
intptr_t silica_read(int fd, void *buf, size_t len);
intptr_t silica_write(int fd, const void *buf, size_t len);
int64_t silica_seek(int fd, int64_t offset, int whence);
int silica_sync(int fd);
int silica_truncate(int fd, uint64_t size);
int silica_close(int fd);
int silica_mkdir(const char *path);
/* A file, or an empty directory. */
int silica_remove(const char *path);
/* Move an entry within a granted directory capability. */
int silica_rename(const char *old_path, const char *new_path);
int silica_stat(const char *path, struct silica_stat *out);
/* The next entry of a directory opened with SILICA_O_DIRECTORY: 1, or 0
 * at its end. */
int silica_next_entry(int fd, struct silica_entry *out);
/* Capability-scoped lexical working directory (within granted directories). */
int silica_getcwd(char *buf, size_t len);
int silica_chdir(const char *path);
/* An in-process capability-scoped byte pipe: fds[0] reads, fds[1] writes. */
int silica_pipe(int fds[2]);

/* silica_spawn_ex flags. */
#define SILICA_SPAWN_PASS_LAUNCHER (1u << 0)

/* Capability-scoped child processes (via silica.proc.Launcher; zero fork/exec,
 * zero implicit inheritance). Requires a `launcher=<grant>` capability; fails
 * with -SILICA_EACCES without one or on an ungranted program path. */
int silica_spawn(
    const char *program_path,
    const char *name,
    const char *options,
    uint8_t memory_bits,
    const int *dir_fds,
    size_t dir_count,
    int *stdout_fd,
    int *stderr_fd
);
/* Extended capability-scoped spawn: supports arbitrary-size lent `argv` and
 * `envp` frames (NULL-terminated arrays, or NULL for none), parent->child
 * `stdin_fd` shared-memory pipe, and explicit `SILICA_SPAWN_PASS_LAUNCHER`
 * delegation (0 = child receives NO launcher capability). */
int silica_spawn_ex(
    const char *program_path,
    const char *name,
    const char *options,
    const char *const *argv,
    const char *const *envp,
    uint8_t memory_bits,
    const int *dir_fds,
    size_t dir_count,
    uint32_t flags,
    int *stdin_fd,
    int *stdout_fd,
    int *stderr_fd
);
/* Wait for child proc_id to exit or fault (zero polling) and reap it. */
int silica_wait(int proc_id, int64_t *status_out, int *faulted_out);
/* Terminate child proc_id immediately via O(1) Untyped revocation. */
int silica_kill(int proc_id);

/* Threads: they share the program's one scheduling context. A thread's
 * function must return for silica_thread_join to come back. */
uint32_t silica_thread_start(void (*f)(uintptr_t), uintptr_t arg, size_t stack);
int silica_thread_join(uint32_t tid);
/* Wait while *word == expected: 0 when woken, -SILICA_EAGAIN if it was
 * not, -SILICA_ETIMEDOUT after timeout_ns (negative: no limit). */
int silica_futex_wait(uint32_t *word, uint32_t expected, int64_t timeout_ns);
/* Wake up to count waiters: how many were woken. */
int silica_futex_wake(uint32_t *word, int count);

/* Time: the monotonic clock (nanoseconds since boot), and sleeping. */
uint64_t silica_clock_ns(void);
void silica_sleep_ns(uint64_t ns);

/* Memory, randomness, options, the end. */
void *silica_alloc(size_t size, size_t align);
void silica_free(void *ptr, size_t size, size_t align);
void silica_random(void *buf, size_t len);
const char *silica_option(const char *key);
_Noreturn void silica_exit(int status);

#ifdef __cplusplus
}
#endif

#endif
