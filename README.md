# system

Silica's userspace runtime, core services, modular drivers, storage/networking stacks, and in-OS test workloads. Depends only on `idl` and `kernel/{libsys,silica-formats,silica-accel}`; its tests also use `devtools`.

## Workspace Crates

### Runtime, Process & Shared Libraries
- `rt` (`silica-rt`): process entry, panic handler, IPC buffer/server loops, memory/buddy/heap allocator, MMIO, lock-free rings, logging, ChaCha20 RNG.
- `proc` (`silica-proc`): ELF loader & capability-scoped process spawner, lent-memory zero-page fault absorption, restart backoff.
- `hosted` (`silica-hosted`): the C interface for programs that want no C library, one object (`silica.o`, built by `tools/lib/build.sh`): `include/silica.h`, the `silica_*` functions. Files and directories are the directory capabilities the program was granted (option `dirs=<name>:<grant>,...`; `/<name>/...`, relative paths in `cwd=` or the first; `..` never leaves a grant), threads are kernel threads on the program's scheduling context, futexes wait on a per-thread notification, options are the environment. No global namespace, no `fork`, no `exec`, no `ioctl`.
- `wasm` (`silica-wasm`): a WebAssembly interpreter (`no_std`, no `unsafe`, no external crate): core 2.0 as compilers emit it (MVP, sign extension, saturating conversions, multiple values, bulk memory, reference types), validated whole at load, branches resolved then; every fault a trap; `Limits` bound memory pages, table elements, stack values and frames, and the memory a module may grow to is reserved when it is instantiated.
- `wasi`: the WASI 0.2 host, a program that runs one module (`wasi:filesystem`, `io`, `clocks`, `random`, `cli`, canonical ABI). Every handle is something it holds: a descriptor is a directory capability its parent granted (`dirs=<name>:<grant>[:r]`) or one opened through it; paths never leave it; a revoked grant fails as `access`; a forged handle traps. Exit status 0, 1 (failed), 2 (not runnable), 3 (trapped).
- `protocols`: compiled `silica.*` IDL bindings, capability scope/badge bitmasks, wire pagination helpers.
- `queue`: zero-copy `silica_queue` shared-memory submission/completion ring client & provider.
- `crypto`: `no_std` ChaCha20-Poly1305, AES-128-GCM, X25519, BLAKE2s, SHA-256/HMAC, Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`), and the ECDSA (P-256, P-384) and RSA (2048 to 4096 bits) signatures of web certificates, which it verifies and never makes.
- `tls`: TLS 1.3 and X.509. Records are sealed with AES-128-GCM when both ends have it in the processor and with ChaCha20-Poly1305 otherwise; a key is replaced before it wears out and when the peer asks. A chain is taken from a root in the list it was given, for a server, by Ed25519, ECDSA or RSA; a root that cannot be read is skipped and counted, and an issuer with name constraints is not used. `tls/vectors` are [Project Wycheproof](https://github.com/C2SP/wycheproof)'s, at commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, under the Apache License in that directory.
- `inet`: zero-alloc Ethernet/ARP/IPv4/ICMP/UDP/DHCP/SNTP/TCP wire parsers, TCP state machine, and `net.config` settings parser (`inet/fuzz/`).
- `audio` (`silica-audio`): `silica.audio.Device` shared PCM ring geometry & validation helpers.
- `input` (`silica-input`): `silica.input.Device` v3 tagged 8-byte keyboard/pointer/tablet event codec.
- `net`: `silica.net.Device` class framework & `silica.net.Tcp` client library (`net/fuzz/`).
- `storage/block`: `silica.block.Device` class framework & block client library.
- `console/grid`: terminal cell grid & text rendering logic.
- `remote/proto`: Noise IK session framing, owners file parsing, and the owner line → per-protocol scope mapping init mints from.
- `init/manifest`: service manifest parser, dependency sort, `controls=` scope resolver and `owners=` per-owner grants.

### Core System Services
- `init`: root task, manifest service manager (`silica.system.Manager`), live ELF `update`/rollback, orderly shutdown & watchdog petting.
- `devmgr`: ACPI/PCIe ECAM enumerator, BAR/MSI-X/hotplug manager, IOMMU-confined driver supervisor (`silica.device.Manager`, `devmgr/fuzz/`).
- `storage/partitions`: GPT parser (primary + backup) handing out narrowed partition capabilities (`silica.block.Partitions`).
- `storage/fs`: the native filesystem engine: one copy-on-write B+tree whose every block is sealed (ChaCha20-Poly1305) under the pointer that names it, so the superblock authenticates the whole volume (integrity, replay and encryption in one structure); a `sync` is the data and one superblock carrying a redo log, one flush (`storage/fs/fuzz/`).
- `storage/serve`: the one server of `silica.fs.{Directory,File}` over whatever implements `silica_fs::Volume`: what `fsd` and each foreign volume's process run.
- `storage/interop`: other systems' volumes read as hostile input: FAT12/16/32 and exFAT (read-write), ext2/3/4 and ISO 9660 with Rock Ridge and Joliet (read-only), each a `silica_fs::Volume` over a byte-addressed medium; host-tested against the systems' own tools and fuzzed.
- `storage/volumes`, `storage/volfs`: `silica.fs.Volumes`. The service starts one `volfs` process per volume, which holds that partition and nothing else of the machine, and reads none of the volume itself; a root's capability is a capability to the process's endpoint, which is the service's object, so `close`, the process's end and its fault all revoke every capability to the volume in one step.
- `storage/pkg`, `pkgstore`: a bundle's manifest (every file by path, length and BLAKE2s-256; its own digest is the bundle's identity) and the package store (`silica.pkg.Store`): bundles signed by the machine's keys (`pkg.keys`, Ed25519 and ML-DSA-87 together) are taken in file by file, each checked against the manifest, kept once by digest on the native volume and served as directories that only read.
- `slots`: `silica.system.Slots`, the system as it is installed on a disk (`silica_formats::slots`): finds the disk the loader booted from by its GUID (`boot.slot`), ends a slot's trial when init says the system came up (`silica_rt::UP`), writes an update into the slot that does not run and checks it back from the disk as the loader will (`boot.keys`) before putting it on trial, and installs the running system on another disk (the loader's partition and the running slot copied, the table written last).
- `storage/fsd`: that volume on the machine's data partition, sealed to the machine's secret (key slot 0) and, once an administrator has asked for one, to a recovery key (slot 1; `recovery_key` gives it once and keeps nothing, `recover` opens the volume with it in another machine and makes it that machine's), as `silica.fs.{Directory,File}`: a capability's badge is the object and the rights, so the service keeps no table of open files and capabilities outlive its restarts.
- `storage/fskey`: the one process that holds the machine volume's key (`secrets`, `key`), as `silica.fs.Seal`: it seals and opens blocks in a frame `fsd` lends it, and unlocks, creates and re-seals the volume key from the superblock's slots, so the address space every file call enters holds no key to the volume's blocks.
- `netd`: userspace TCP/IP/DHCP/SNTP stack (`silica.net.Tcp`); a provisioned `net.config` (address, router, dns, ntp) replaces DHCP. Listeners, connections, UDP sockets, DNS queries and delegations are shared by one rule (`silica-inet`'s `share`): a service, and then a program it delegated to, may take more only while a quarter of what is left stays free, so none can take the last. What a program delegates on counts as its own.
- `logd`: per-service lock-free log ring collector & reader (`silica.log.Reader`).
- `entropy`: hardware RNG collector & ChaCha20 reseed service (`silica.entropy.Source`).
- `console`: local framebuffer/keyboard/serial terminal multiplexer (`silica.console.Terminal`).
- `shell`: interactive local management shell.
- `remote`: Noise IK remote management router (`silica.remote.Session`): forwards each owner's calls to `silica.system.Manager`, `silica.log.Reader`, `silica.device.Manager` and `silica.net.Tcp` through capabilities `init` mints per owner (`owners=`); holds no authority of its own.
- `httpd`: HTTP/1.1 workload server over `silica.net.Tcp`.

### Userspace Drivers
- `drivers/framework`: shared DMA/IOMMU, interrupt watch/quiet, register-settle, and virtio transport helpers.
- `drivers/virtio-blk`, `drivers/virtio-net`, `drivers/virtio-console`, `drivers/virtio-input`, `drivers/virtio-rng`: virtio class drivers.
- `drivers/nvme`, `drivers/ahci`: native NVMe (multi-namespace) and SATA AHCI 1.3.1 block drivers (`< 3k` LOC each).
- `drivers/tpm2`: TPM 2.0 driver over the command/response buffer interface (`silica.tpm.Device`, isolated address space): PCRs, random bits, secrets sealed in the TPM to a PCR policy, quotes signed by a key of the TPM's endorsement hierarchy. Holds no key and nothing loaded between calls; restarted by `devmgr` under its clients, whose capabilities stay good.
- `drivers/e1000e`: Intel 82574L Ethernet driver.
- `drivers/fbdisplay`: GOP framebuffer display driver.
- `drivers/watchdog-esb`: Intel 6300ESB hardware watchdog driver.
- `drivers/virtio-rogue`: hostile driver for IOMMU DMA & interrupt-remapping confinement tests (`harness`).
- `remote-rogue`: hostile stand-in for `remote` (`check:`), proving a compromised remote holds only its owners' minted authority.

### Test & Benchmark Workloads (`checks/`, `stress`, `systest`, `hostedcheck`, `wasicheck`)
- `checks/{hello,echo-server,echo-client,trial-server,trial-client}`, `stress`, `systest`: IPC, spawn, isolation, and clean-room IDL checks.
- `checks/{blkcheck,blkload,partcheck,netcheck,netload,netfault,tcphog,endhog,svcload,entropycheck,fscheck,fsbench,tpmcheck,volcheck,pkgcheck,remote-rogue}`, `hostedcheck`, `wasicheck`: storage, filesystem (`fs_*` benchmarks), network, fault-recovery, restart, sandbox, and adversarial workload tests.

## Memory an application borrows

An application that declares `system:pressure` can borrow from its session in two
ways.

Its heap grows by itself. When the memory it was given runs out, `silica-rt` asks
the session for more (`Pressure.grow`), and gives a loan back as soon as nothing
in it is used. Growth is granted only while memory is plentiful, and is never
taken back while the program lives: pressure stops further growth and nothing
else. Loans hold the heap's pages alone. Threads, capability tables and page
tables stay in the program's own memory, of which the heap leaves them 512 KiB.
`Kit` and `Window` applications have this without asking; another program calls
`silica_sdk::Grants::grow_heap`.

Data it can make again goes in a cache, which pressure may take away:
`silica_sdk::Grants::pressure_client` and `silica_sdk::lease::Cache::acquire`. Keep
the source of truth in ordinary memory. The cache copies bytes in and out, consumes
reclaim notifications on access or `retained()`, and reports `Error::Reclaimed` when
the contents are lost. Drop it to return the loan. Never feed a loan
from `acquire_lease` to the heap, a thread stack, or page tables.

The broker reserves an independent parent one order larger than a cache's loan:
64 KiB consume 128 KiB of provider memory before metadata. Growth comes as the two
halves of its parent and wastes nothing. Either is admitted only if enough stays
free afterwards. Pressure telemetry describes the session
provider’s Untyped pool only.

## Local Checks

```sh
./tools/boot.sh --system                                          # boot system image in QEMU
dev test --guest <name>                                           # boot a guest test that a crate declares (../devtools/README.md)
./tools/test.sh --guest <name>                                    # any guest test, also one that no crate declares yet
./tools/test.sh --fast --repo system                              # host tests, clippy, builds, fast system guests
./tools/fuzz.sh --repo system                                     # fuzz rt, proc, devmgr, inet, net
```

License: MIT OR Apache-2.0.
