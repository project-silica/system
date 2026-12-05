/* wasi-files: a WASI program in the sandbox wasicheck makes it: two
   preopened directories, `work` (its own) and `ro` (read only). It checks
   that it reaches what it was given and nothing above or beside it, then
   says it is ready (`work/ready`) and waits for `work` to be taken away
   while it runs: every use of it must then fail as `access`. */
#include "wasi.h"

static int failed;
static void check(int ok, const char *what) {
  if (!ok) { say("wasi-files: FAILED: "); say(what); say("\n"); failed = 1; }
}
static r_handle open_(i32 dir, const char *path, i32 oflags, i32 flags) {
  r_handle h; open_at(dir, 0, path, len_of(path), oflags, flags, &h); return h;
}

EXPORT("wasi:cli/run@0.2.0#run") int run(void) {
  preopens pre;
  get_directories(&pre);
  i32 work = -1, ro = -1;
  for (u32 i = 0; i < pre.len; i++) {
    if (pre.ptr[i].len == 4 && same(pre.ptr[i].name, "work", 4)) work = (i32)pre.ptr[i].handle;
    if (pre.ptr[i].len == 2 && same(pre.ptr[i].name, "ro", 2)) ro = (i32)pre.ptr[i].handle;
  }
  check(pre.len == 2 && work >= 0 && ro >= 0, "the preopens are work and ro, and nothing else");
  if (failed) return 1;

  /* What it was given. */
  r_handle h = open_(work, "given.txt", 0, D_READ);
  check(!h.err, "work/given.txt opens");
  r_read r; desc_read(h.v.handle, 100, 0, &r);
  check(!r.err && r.v.ok.len == 20 && same(r.v.ok.ptr, "given by the parent\n", 20) && r.v.ok.eof, "work/given.txt reads as written");
  drop_descriptor(h.v.handle);

  /* Nothing above or beside it. */
  static const char *escapes[] = { "..", "../ro/readme.txt", "/given.txt", "a/../../ro", "../..", "./../work/given.txt", "../../../../../etc" };
  for (u32 i = 0; i < sizeof escapes / sizeof *escapes; i++) {
    h = open_(work, escapes[i], 0, D_READ);
    check(h.err && h.v.code == E_NOT_PERMITTED, escapes[i]);
    r_stat s; stat_at(work, 0, escapes[i], len_of(escapes[i]), &s);
    check(s.err && s.v.code == E_NOT_PERMITTED, escapes[i]);
  }
  /* `..` is taken back by name, never above the directory. */
  h = open_(work, "missing/../given.txt", 0, D_READ);
  check(!h.err, "missing/../given.txt is given.txt");
  if (!h.err) drop_descriptor(h.v.handle);

  /* The read-only directory: read, never changed. */
  h = open_(ro, "readme.txt", 0, D_READ);
  check(!h.err, "ro/readme.txt opens to read");
  desc_read(h.v.handle, 100, 0, &r);
  check(!r.err && r.v.ok.len == 10 && same(r.v.ok.ptr, "read only\n", 10), "ro/readme.txt reads");
  drop_descriptor(h.v.handle);
  h = open_(ro, "readme.txt", 0, D_READ | D_WRITE);
  check(h.err, "ro/readme.txt does not open to write");
  h = open_(ro, "new.txt", O_CREATE, D_READ | D_WRITE);
  check(h.err, "nothing is made in ro");
  r_unit u; unlink_at(ro, "readme.txt", 10, &u);
  check(u.err, "nothing is removed from ro");
  mkdir_at(ro, "sub", 3, &u);
  check(u.err, "no directory is made in ro");

  /* Its own directory: written, read back, listed. */
  h = open_(work, "out.txt", O_CREATE | O_TRUNCATE, D_READ | D_WRITE);
  check(!h.err, "work/out.txt is made");
  r_handle s; write_via_stream(h.v.handle, 0, &s);
  check(!s.err, "work/out.txt takes a stream");
  r_stream e; out_write(s.v.handle, "written by wasm\n", 16, &e);
  check(!e.err, "the stream writes");
  drop_out(s.v.handle);
  r_u64 w; desc_write(h.v.handle, "!", 1, 16, &w);
  check(!w.err && w.v.n == 1, "a write at an offset");
  desc_read(h.v.handle, 100, 0, &r);
  check(!r.err && r.v.ok.len == 17 && same(r.v.ok.ptr, "written by wasm\n!", 17), "work/out.txt reads back");
  drop_descriptor(h.v.handle);
  r_stat st; stat_at(work, 0, "out.txt", 7, &st);
  check(!st.err && st.v.s.type == T_REGULAR && st.v.s.size == 17, "work/out.txt's size");
  r_handle d; read_directory(work, &d);
  check(!d.err, "work lists");
  int seen = 0;
  for (;;) {
    r_entry en; read_entry(d.v.handle, &en);
    if (en.err || !en.v.ok.some) break;
    if (en.v.ok.e.len == 9 && same(en.v.ok.e.name, "given.txt", 9)) seen |= 1;
    if (en.v.ok.e.len == 7 && same(en.v.ok.e.name, "out.txt", 7)) seen |= 2;
  }
  drop_entries(d.v.handle);
  check(seen == 3, "work's entries");

  /* Time and chance. */
  check(random_u64() != random_u64(), "two random numbers differ");
  u64 t0 = monotonic_now();
  sleep_ns(20000000);
  check(monotonic_now() - t0 >= 20000000, "a 20 ms sleep lasts 20 ms");
  if (failed) return 1;
  say("wasi-files: the sandbox holds\n");

  /* Ready: work is taken away while this runs. */
  h = open_(work, "ready", O_CREATE, D_READ | D_WRITE);
  check(!h.err, "work/ready is made");
  drop_descriptor(h.v.handle);
  for (u32 i = 0; i < 3000 && !failed; i++) {
    h = open_(work, "given.txt", 0, D_READ);
    if (h.err) {
      if (h.v.code != E_ACCESS) { say("wasi-files: work, taken away, failed with error-code "); say_u64(h.v.code); say("\n"); }
      check(h.v.code == E_ACCESS, "work, taken away, fails as access");
      say("wasi-files: work was taken away: access, after ");
      say_u64(i);
      say(" tries\n");
      return failed;
    }
    drop_descriptor(h.v.handle);
    sleep_ns(10000000);
  }
  check(0, "work was never taken away");
  return 1;
}
