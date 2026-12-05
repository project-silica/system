/* What a hostile or broken program does to the machine running it: each
   export must end in a trap or a refusal, never in the interpreter's
   failure (tests/hostile.rs). */
typedef unsigned u32; typedef int i32; typedef unsigned long long u64;
__attribute__((export_name("recurse"))) u64 recurse(u64 n) { volatile u64 pad[4] = {n, n, n, n}; return recurse(n + 1) + pad[n & 3]; }
__attribute__((export_name("load"))) u32 load(u32 addr) { return *(volatile u32 *)(unsigned long)addr; }
__attribute__((export_name("store"))) void store(u32 addr, u32 v) { *(volatile u32 *)(unsigned long)addr = v; }
__attribute__((export_name("div"))) i32 div_(i32 a, i32 b) { return a / b; }
__attribute__((export_name("grow"))) i32 grow(i32 pages) { return (i32)__builtin_wasm_memory_grow(0, pages); }
__attribute__((export_name("size"))) i32 size(void) { return (i32)__builtin_wasm_memory_size(0); }
__attribute__((export_name("trap"))) void trap(void) { __builtin_trap(); }
typedef u64 (*fn)(u64);
__attribute__((export_name("call"))) u64 call(u32 i, u64 x) { return ((fn)(unsigned long)i)(x); }
__attribute__((export_name("spin"))) u64 spin(u64 n) { u64 x = 0; for (u64 i = 0; i < n; i++) x = x * 31 + i; return x; }
__attribute__((export_name("copy"))) void copy(u32 d, u32 s, u32 n) { __builtin_memmove((void *)(unsigned long)d, (void *)(unsigned long)s, n); }
