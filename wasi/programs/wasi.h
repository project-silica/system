/* WASI 0.2's functions as the canonical ABI lowers them to core
   WebAssembly, for C programs built with nothing else (clang
   --target=wasm32 -nostdlib): what a component's adapter or wit-bindgen
   would declare. A result that does not fit one value is written where
   the last argument points, laid out as the structures below. */
#ifndef WASI_H
#define WASI_H

typedef unsigned char u8;
typedef unsigned u32;
typedef int i32;
typedef unsigned long long u64;

#define WASI(iface, name) __attribute__((import_module(iface "@0.2.0"), import_name(name)))
#define EXPORT(name) __attribute__((export_name(name)))

/* error-code */
enum { E_ACCESS = 0, E_BAD_DESCRIPTOR = 3, E_EXIST = 7, E_INVALID = 12, E_IO = 13, E_IS_DIRECTORY = 14,
       E_NO_ENTRY = 20, E_NOT_DIRECTORY = 24, E_NOT_PERMITTED = 31, E_READ_ONLY = 33 };
/* descriptor-flags, open-flags, descriptor-type */
enum { D_READ = 1, D_WRITE = 2, D_MUTATE = 32 };
enum { O_CREATE = 1, O_DIRECTORY = 2, O_EXCLUSIVE = 4, O_TRUNCATE = 8 };
enum { T_DIRECTORY = 3, T_REGULAR = 6 };

/* wasi:sockets/network error-code */
enum { NET_ACCESS_DENIED = 1 };

typedef struct { u8 err; union { u32 handle; u8 code; } v; } r_handle;
typedef struct { u8 err; u8 code; } r_unit;
typedef struct { u8 err; union { u64 n; u8 code; } v; } r_u64;
typedef struct { u8 err; union { struct { u64 lower; u64 upper; } h; u8 code; } v; } r_hash;
typedef struct { u8 err; union { struct { u8 *ptr; u32 len; u8 eof; } ok; u8 code; } v; } r_read;
typedef struct { u8 err; union { struct { u8 some; struct { u8 type; char *name; u32 len; } e; } ok; u8 code; } v; } r_entry;
typedef struct { u64 seconds; u32 nanoseconds; } datetime;
typedef struct { u8 some; datetime t; } maybe_time;
typedef struct { u8 err; union { struct { u8 type; u64 links; u64 size; maybe_time access, modification, change; } s; u8 code; } v; } r_stat;
typedef struct { u8 err; struct { u8 closed; u32 error; } e; } r_stream;
typedef struct { u32 handle; char *name; u32 len; } preopen;
typedef struct { preopen *ptr; u32 len; } preopens;
typedef struct { char *key; u32 key_len; char *val; u32 val_len; } env_pair;
typedef struct { env_pair *ptr; u32 len; } env_list;

WASI("wasi:filesystem/preopens", "get-directories") void get_directories(preopens *ret);
WASI("wasi:filesystem/types", "[method]descriptor.open-at")
void open_at(i32 self, i32 path_flags, const char *path, u32 len, i32 open_flags, i32 flags, r_handle *ret);
WASI("wasi:filesystem/types", "[method]descriptor.read") void desc_read(i32 self, u64 len, u64 offset, r_read *ret);
WASI("wasi:filesystem/types", "[method]descriptor.write") void desc_write(i32 self, const void *p, u32 len, u64 offset, r_u64 *ret);
WASI("wasi:filesystem/types", "[method]descriptor.stat-at") void stat_at(i32 self, i32 path_flags, const char *p, u32 len, r_stat *ret);
WASI("wasi:filesystem/types", "[method]descriptor.metadata-hash-at")
void metadata_hash_at(i32 self, i32 path_flags, const char *p, u32 len, r_hash *ret);
WASI("wasi:filesystem/types", "[method]descriptor.read-directory") void read_directory(i32 self, r_handle *ret);
WASI("wasi:filesystem/types", "[method]directory-entry-stream.read-directory-entry") void read_entry(i32 self, r_entry *ret);
WASI("wasi:filesystem/types", "[method]descriptor.unlink-file-at") void unlink_at(i32 self, const char *p, u32 len, r_unit *ret);
WASI("wasi:filesystem/types", "[method]descriptor.create-directory-at") void mkdir_at(i32 self, const char *p, u32 len, r_unit *ret);
WASI("wasi:filesystem/types", "[method]descriptor.remove-directory-at") void rmdir_at(i32 self, const char *p, u32 len, r_unit *ret);
WASI("wasi:filesystem/types", "[method]descriptor.rename-at")
void rename_at(i32 self, const char *old_p, u32 old_len, i32 new_dir, const char *new_p, u32 new_len, r_unit *ret);
WASI("wasi:filesystem/types", "[method]descriptor.write-via-stream") void write_via_stream(i32 self, u64 offset, r_handle *ret);
WASI("wasi:filesystem/types", "[resource-drop]descriptor") void drop_descriptor(i32 self);
WASI("wasi:filesystem/types", "[resource-drop]directory-entry-stream") void drop_entries(i32 self);
WASI("wasi:io/streams", "[method]output-stream.blocking-write-and-flush") void out_write(i32 self, const void *p, u32 len, r_stream *ret);
WASI("wasi:io/streams", "[resource-drop]output-stream") void drop_out(i32 self);
WASI("wasi:cli/environment", "get-environment") void get_environment(env_list *ret);
WASI("wasi:cli/stdout", "get-stdout") i32 get_stdout(void);
WASI("wasi:cli/exit", "exit") void wasi_exit(i32 failed);
WASI("wasi:random/random", "get-random-u64") u64 random_u64(void);
WASI("wasi:clocks/monotonic-clock", "now") u64 monotonic_now(void);
WASI("wasi:clocks/monotonic-clock", "subscribe-duration") i32 subscribe_duration(u64 ns);
WASI("wasi:io/poll", "[method]pollable.block") void pollable_block(i32 self);
WASI("wasi:io/poll", "[resource-drop]pollable") void drop_pollable(i32 self);
WASI("wasi:sockets/instance-network", "instance-network") i32 instance_network(void);
WASI("wasi:sockets/network", "[resource-drop]network") void drop_network(i32 self);
WASI("wasi:sockets/tcp-create-socket", "create-tcp-socket") void create_tcp_socket(i32 family, r_handle *ret);
WASI("wasi:sockets/tcp", "[method]tcp-socket.start-connect")
void tcp_start_connect(i32 self, i32 net, i32 fam, i32 port, i32 a0, i32 a1, i32 a2, i32 a3,
                       i32 p4, i32 p5, i32 p6, i32 p7, i32 p8, i32 p9, r_unit *ret);
WASI("wasi:sockets/tcp", "[resource-drop]tcp-socket") void drop_tcp_socket(i32 self);
WASI("wasi:sockets/ip-name-lookup", "resolve-addresses") void resolve_addresses(i32 net, const char *name, u32 len, r_handle *ret);

/* The memory the host returns lists in: a bump allocator. */
static unsigned char wasi_heap[1 << 16];
static u32 wasi_top;
EXPORT("cabi_realloc") void *cabi_realloc(void *old, u32 old_size, u32 align, u32 size) {
  wasi_top = (wasi_top + align - 1) & ~(align - 1);
  if (wasi_top + size > sizeof wasi_heap) __builtin_trap();
  unsigned char *p = wasi_heap + wasi_top;
  wasi_top += size;
  for (u32 i = 0; old && i < old_size && i < size; i++) p[i] = ((unsigned char *)old)[i];
  return p;
}

__attribute__((unused)) static u32 len_of(const char *s) { u32 n = 0; while (s[n]) n++; return n; }
__attribute__((unused)) static int same(const void *a, const void *b, u32 n) {
  for (u32 i = 0; i < n; i++) if (((const u8 *)a)[i] != ((const u8 *)b)[i]) return 0;
  return 1;
}
static i32 wasi_stdout = -1;
static void say(const char *s) {
  r_stream r;
  if (wasi_stdout < 0) wasi_stdout = get_stdout();
  out_write(wasi_stdout, s, len_of(s), &r);
}
__attribute__((unused)) static void say_u64(u64 v) {
  char b[24]; int i = 23; b[i] = 0;
  do { b[--i] = '0' + v % 10; v /= 10; } while (v);
  say(b + i);
}
__attribute__((unused)) static void sleep_ns(u64 ns) { i32 p = subscribe_duration(ns); pollable_block(p); drop_pollable(p); }
#endif
