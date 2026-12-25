#ifndef SILICA_H
#define SILICA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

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
#define SILICA_ENOSYS 38
#define SILICA_ENOTEMPTY 39
#define SILICA_ETIMEDOUT 110

#define SILICA_O_READ 0
#define SILICA_O_WRITE 1
#define SILICA_O_READ_WRITE 2
#define SILICA_O_CREATE 0100
#define SILICA_O_EXCLUSIVE 0200
#define SILICA_O_TRUNCATE 01000
#define SILICA_O_APPEND 02000
#define SILICA_O_DIRECTORY 0200000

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

int silica_open(const char *path, int flags);
intptr_t silica_read(int fd, void *buf, size_t len);
intptr_t silica_write(int fd, const void *buf, size_t len);
int64_t silica_seek(int fd, int64_t offset, int whence);
int silica_sync(int fd);
int silica_truncate(int fd, uint64_t size);
int silica_close(int fd);
int silica_mkdir(const char *path);
int silica_remove(const char *path);
int silica_rename(const char *old_path, const char *new_path);
int silica_stat(const char *path, struct silica_stat *out);
int silica_next_entry(int fd, struct silica_entry *out);
int silica_pipe(int fds[2]);

uint32_t silica_thread_start(void (*f)(uintptr_t), uintptr_t arg, size_t stack);
int silica_thread_join(uint32_t tid);
int silica_futex_wait(uint32_t *word, uint32_t expected, int64_t timeout_ns);
int silica_futex_wake(uint32_t *word, int count);

uint64_t silica_clock_ns(void);
void silica_sleep_ns(uint64_t ns);

void *silica_alloc(size_t size, size_t align);
void silica_free(void *ptr, size_t size, size_t align);
void silica_random(void *buf, size_t len);
const char *silica_option(const char *key);
_Noreturn void silica_exit(int status);

#ifdef __cplusplus
}
#endif

#endif
