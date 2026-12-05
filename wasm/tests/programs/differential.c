/* The differential oracle (tests/differential.rs): one program built for
   the host by clang and run there, and for wasm32 and run by the
   interpreter; every export must give the same bits on both. It works
   the integer, float, memory and control instructions compilers emit. */
typedef unsigned long long u64; typedef long long i64; typedef unsigned u32; typedef int i32;
static u64 mix(u64 h, u64 v) { h ^= v; h *= 0x100000001b3ULL; return h ^ (h >> 29); }
__attribute__((export_name("fib"))) i32 fib(i32 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
__attribute__((export_name("ints"))) u64 ints(u64 seed) {
  u64 h = 1469598103934665603ULL; u64 x = seed;
  for (int i = 0; i < 2000; i++) {
    x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    u32 a = (u32)(x >> 7), b = (u32)(x >> 33) | 1; i32 sa = (i32)a, sb = (i32)b;
    i64 la = (i64)x, lb = (i64)(x >> 3) | 1;
    h = mix(h, a / b); h = mix(h, a % b); h = mix(h, (u32)(sa / sb)); h = mix(h, (u32)(sa % sb));
    h = mix(h, (u64)(la / lb)); h = mix(h, (u64)(la % lb)); h = mix(h, x / ((x >> 5) | 1));
    h = mix(h, a << (b & 31)); h = mix(h, (u32)(sa >> (b & 31))); h = mix(h, x >> (a & 63));
    h = mix(h, __builtin_clz(a | 1)); h = mix(h, __builtin_ctzll(x | 1)); h = mix(h, __builtin_popcountll(x));
    h = mix(h, (a << 7) | (a >> 25)); h = mix(h, (u64)(signed char)a); h = mix(h, (u64)(short)x);
    h = mix(h, (u64)(i64)(i32)x); h = mix(h, a < b); h = mix(h, sa < sb); h = mix(h, la >= lb);
  }
  return h;
}
__attribute__((export_name("floats"))) u64 floats(u64 seed) {
  u64 h = 1469598103934665603ULL; u64 x = seed;
  for (int i = 0; i < 2000; i++) {
    x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    double d = (double)(i64)x / 1e9, e = (double)(x >> 11) / 3.0 + 0.5; float f = (float)d, g = (float)e;
    union { double d; u64 u; } ud; union { float f; u32 u; } uf;
    ud.d = d * e + d / e - __builtin_sqrt(e); h = mix(h, ud.u);
    uf.f = f * g - f / g + __builtin_sqrtf(g); h = mix(h, uf.u);
    ud.d = __builtin_floor(d) + __builtin_ceil(e) + __builtin_trunc(d) + __builtin_nearbyint(d * 0.5); h = mix(h, ud.u);
    uf.f = __builtin_floorf(f) + __builtin_ceilf(g) + __builtin_truncf(f) + __builtin_rintf(f * 0.5f); h = mix(h, uf.u);
    ud.d = (d < e ? d : e) + (d > -e ? d : -e) + __builtin_copysign(e, d) + __builtin_fabs(d); h = mix(h, ud.u);
    h = mix(h, (u64)(i64)(d)); h = mix(h, (u32)(i32)(f / 1000)); h = mix(h, (u64)(e)); h = mix(h, (u32)(g / 1e6f));
    ud.d = (double)x + (double)(i64)x + (double)(u32)x + (double)(i32)x; h = mix(h, ud.u);
    uf.f = (float)x + (float)(i64)x + (float)(u32)x + (float)(i32)x; h = mix(h, uf.u);
    ud.d = (double)f; h = mix(h, ud.u); uf.f = (float)e; h = mix(h, uf.u);
    h = mix(h, d < e); h = mix(h, f >= g); h = mix(h, d == d);
  }
  return h;
}
static char buf[4096];
__attribute__((export_name("mem"))) u64 mem(u64 seed) {
  u64 h = 0; for (int i = 0; i < 4096; i++) buf[i] = (char)(seed >> (i % 57)) + i;
  for (int r = 0; r < 50; r++) { __builtin_memmove(buf + (r * 37) % 1000, buf + (r * 91) % 2000, 1500); __builtin_memset(buf + r * 13, r, 100); }
  for (int i = 0; i < 4096; i += 8) { u64 v; __builtin_memcpy(&v, buf + i, 8); h = mix(h, v); }
  return h;
}
typedef u64 (*fn)(u64);
static u64 sq(u64 x) { return x * x; } static u64 inc(u64 x) { return x + 1; } static u64 neg(u64 x) { return -x; }
static fn fns[3] = { sq, inc, neg };
__attribute__((export_name("indirect"))) u64 indirect(u64 seed) {
  u64 h = seed; for (int i = 0; i < 300; i++) { h = fns[(h >> 3) % 3](h) ^ i; switch (h % 7) { case 0: h += 3; break; case 1: h *= 5; break; case 2: h ^= 77; break; case 3: case 4: h -= 1; break; default: h >>= 1; } }
  return h;
}
#ifndef __wasm__
#include <stdio.h>
int main(void) {
  for (u64 s = 1; s < 4; s++)
    printf("%d %llu %llu %llu %llu\n", fib(18 + (int)s), ints(s * 0x9e3779b97f4a7c15ULL), floats(s * 0x9e3779b97f4a7c15ULL), mem(s), indirect(s));
  return 0;
}
#endif
