/* wasi-hog: takes all the memory it may and then the stack. It must be
   refused memory past its limit (memory.grow says -1) and still run, and
   its unbounded recursion must end it with a trap, nothing more. */
#include "wasi.h"

#pragma clang diagnostic ignored "-Winfinite-recursion"
static u64 deep(u64 n) { volatile u64 keep = n; return deep(n + 1) + keep; }

EXPORT("wasi:cli/run@0.2.0#run") int run(void) {
  while (__builtin_wasm_memory_grow(0, 1) != (unsigned long)-1) {}
  u32 pages = (u32)__builtin_wasm_memory_size(0);
  say("wasi-hog: memory stops at "); say_u64(pages); say(" pages\n");
  /* Its last byte is its own; growing further is still refused. */
  volatile u8 *last = (volatile u8 *)(unsigned long)(pages * 65536u - 1);
  *last = 7;
  if (*last != 7 || __builtin_wasm_memory_grow(0, 1) != (unsigned long)-1) { say("wasi-hog: FAILED: the memory it has\n"); return 1; }
  say("wasi-hog: recursing\n");
  return (int)deep(0);
}
