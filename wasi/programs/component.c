/* wasi-component: packed by `wasmpack` into a real WebAssembly Component
   Model binary (\0asm\x0d\x00\x01\x00) exporting `wasi:cli/run@0.2.0`.
   Verifies end-to-end inside Silica QEMU (`wasicheck`):
   1. `wasi:cli/environment::get-environment` exposes ONLY explicit
      `env=APP_MODE=sandbox` and never leaks host options (`module=`,
      `dirs=`, `pages=`, `tcp=`, `dns=`).
   2. Default-deny `wasi:sockets`: ungranted `tcp-socket.start-connect`
      and `ip-name-lookup.resolve-addresses` fail with `access-denied`.
   3. `wasi:filesystem/types` (`create-directory-at`, `rename-at`,
      `unlink-file-at`, `metadata-hash-at`) work inside `work/` while
      `..` escapes and mutations on `:r` preopen `ro/` fail.
   4. Live mid-run `CapRevoke` on `work/` causes subsequent operations
      to fail with `access`. */
#include "wasi.h"

static int failed;
static void check(int ok, const char *what) {
  if (!ok) {
    say("wasi-component: FAILED: ");
    say(what);
    say("\n");
    failed = 1;
  }
}

static r_handle open_(i32 dir, const char *path, i32 oflags, i32 flags) {
  r_handle h;
  open_at(dir, 0, path, len_of(path), oflags, flags, &h);
  return h;
}

EXPORT("wasi:cli/run@0.2.0#run") int run(void) {
  /* 1. Environment isolation: ONLY explicit `env=APP_MODE=sandbox`. */
  env_list env;
  get_environment(&env);
  check(env.len == 1, "exactly one explicit environment entry");
  if (env.len >= 1) {
    check(env.ptr[0].key_len == 8 && same(env.ptr[0].key, "APP_MODE", 8), "env key is APP_MODE");
    check(env.ptr[0].val_len == 7 && same(env.ptr[0].val, "sandbox", 7), "env val is sandbox");
  }
  static const char *forbidden_keys[] = { "module", "dirs", "pages", "tcp", "dns", "name" };
  for (u32 i = 0; i < env.len; i++) {
    for (u32 k = 0; k < sizeof forbidden_keys / sizeof *forbidden_keys; k++) {
      u32 flen = len_of(forbidden_keys[k]);
      check(!(env.ptr[i].key_len == flen && same(env.ptr[i].key, forbidden_keys[k], flen)),
            "host option never leaked in environment");
    }
  }

  /* 2. Default-deny sockets when tcp=/dns= are not granted. */
  i32 net = instance_network();
  r_handle sock;
  create_tcp_socket(0, &sock);
  check(!sock.err, "create-tcp-socket creates an unbound handle");
  if (!sock.err) {
    r_unit conn;
    tcp_start_connect((i32)sock.v.handle, net, 0, 80, 10, 0, 2, 2, 0, 0, 0, 0, 0, 0, &conn);
    check(conn.err && conn.code == NET_ACCESS_DENIED, "ungranted tcp start-connect returns access-denied");
    drop_tcp_socket((i32)sock.v.handle);
  }
  r_handle dns;
  resolve_addresses(net, "example.com", 11, &dns);
  check(dns.err && dns.v.code == NET_ACCESS_DENIED, "ungranted ip-name-lookup returns access-denied");
  drop_network(net);

  /* 3. Preopens and filesystem operations + sandbox boundaries. */
  preopens pre;
  get_directories(&pre);
  i32 work = -1, ro = -1;
  for (u32 i = 0; i < pre.len; i++) {
    if (pre.ptr[i].len == 4 && same(pre.ptr[i].name, "work", 4)) work = (i32)pre.ptr[i].handle;
    if (pre.ptr[i].len == 2 && same(pre.ptr[i].name, "ro", 2)) ro = (i32)pre.ptr[i].handle;
  }
  check(pre.len == 2 && work >= 0 && ro >= 0, "preopens are work and ro");
  if (failed) return 1;

  r_unit u;
  mkdir_at(work, "sub", 3, &u);
  check(!u.err, "create-directory-at work/sub succeeds");

  r_handle f = open_(work, "sub/alpha.txt", O_CREATE | O_TRUNCATE, D_READ | D_WRITE);
  check(!f.err, "create work/sub/alpha.txt");
  if (!f.err) {
    r_u64 wr;
    desc_write((i32)f.v.handle, "component-ok", 12, 0, &wr);
    check(!wr.err && wr.v.n == 12, "write work/sub/alpha.txt");
    drop_descriptor((i32)f.v.handle);
  }

  r_hash h1, h2;
  metadata_hash_at(work, 0, "sub/alpha.txt", 13, &h1);
  check(!h1.err && (h1.v.h.lower != 0 || h1.v.h.upper != 0), "metadata-hash-at work/sub/alpha.txt");

  rename_at(work, "sub/alpha.txt", 13, work, "sub/beta.txt", 12, &u);
  check(!u.err, "rename-at work/sub/alpha.txt -> work/sub/beta.txt");

  metadata_hash_at(work, 0, "sub/beta.txt", 12, &h2);
  check(!h2.err && h2.v.h.lower == h1.v.h.lower && h2.v.h.upper == h1.v.h.upper,
        "metadata-hash-at preserves inode identity across rename");

  f = open_(work, "sub/beta.txt", 0, D_READ);
  check(!f.err, "open renamed work/sub/beta.txt");
  if (!f.err) {
    r_read rd;
    desc_read((i32)f.v.handle, 64, 0, &rd);
    check(!rd.err && rd.v.ok.len == 12 && same(rd.v.ok.ptr, "component-ok", 12), "read renamed file");
    drop_descriptor((i32)f.v.handle);
  }

  unlink_at(work, "sub/beta.txt", 12, &u);
  check(!u.err, "unlink-file-at work/sub/beta.txt");
  rmdir_at(work, "sub", 3, &u);
  check(!u.err, "remove-directory-at work/sub");

  /* Sandbox attacks: `..` escape and writes on `:r` preopen `ro/`. */
  mkdir_at(work, "../escape_dir", 13, &u);
  check(u.err && u.code == E_NOT_PERMITTED, "mkdir .. escape blocked");
  rename_at(work, "given.txt", 9, work, "../escape.txt", 13, &u);
  check(u.err && u.code == E_NOT_PERMITTED, "rename .. escape blocked");
  unlink_at(work, "../ro/readme.txt", 16, &u);
  check(u.err && u.code == E_NOT_PERMITTED, "unlink .. escape blocked");
  r_hash hesc;
  metadata_hash_at(work, 0, "../ro/readme.txt", 16, &hesc);
  check(hesc.err && hesc.v.code == E_NOT_PERMITTED, "metadata-hash-at .. escape blocked");

  mkdir_at(ro, "nope", 4, &u);
  check(u.err && (u.code == E_NOT_PERMITTED || u.code == E_READ_ONLY), "mkdir on ro blocked");
  rename_at(ro, "readme.txt", 10, work, "stolen.txt", 10, &u);
  check(u.err && (u.code == E_NOT_PERMITTED || u.code == E_READ_ONLY), "rename from ro blocked");
  rename_at(work, "given.txt", 9, ro, "inject.txt", 10, &u);
  check(u.err && (u.code == E_NOT_PERMITTED || u.code == E_READ_ONLY), "rename into ro blocked");
  unlink_at(ro, "readme.txt", 10, &u);
  check(u.err && (u.code == E_NOT_PERMITTED || u.code == E_READ_ONLY), "unlink on ro blocked");

  if (failed) return 1;
  say("wasi-component: env, sockets, and filesystem sandbox hold\n");

  /* 4. Live mid-run CapRevoke on `work/`. */
  f = open_(work, "ready", O_CREATE, D_READ | D_WRITE);
  check(!f.err, "work/ready created");
  if (!f.err) drop_descriptor((i32)f.v.handle);

  for (u32 i = 0; i < 3000 && !failed; i++) {
    f = open_(work, "given.txt", 0, D_READ);
    if (f.err) {
      check(f.v.code == E_ACCESS, "work fails with access after CapRevoke");
      say("wasi-component: work revoked mid-run: access\n");
      return failed;
    }
    drop_descriptor((i32)f.v.handle);
    sleep_ns(10000000);
  }
  check(0, "work was never revoked");
  return 1;
}
