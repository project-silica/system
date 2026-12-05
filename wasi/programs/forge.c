/* wasi-forge: names resources it was never given. A handle number the
   host never issued must end it with a trap (the canonical ABI's
   rule), not reach anything. */
#include "wasi.h"

EXPORT("wasi:cli/run@0.2.0#run") int run(void) {
  say("wasi-forge: reading through handle 4242\n");
  r_read r;
  desc_read(4242, 100, 0, &r);
  say("wasi-forge: FAILED: the forged handle was answered\n");
  return 1;
}
