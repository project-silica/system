//! Programs a program starts (`__silica_sys_native_proc_spawn_ex`).

unsafe extern "C" {
    fn __silica_sys_native_obj_new(ty: u32, bits: u8, slot_out: *mut u64) -> u64;
    fn __silica_sys_native_obj_destroy(id: u64) -> i32;
    fn __silica_sys_native_proc_spawn_ex(spec: *const Spawn, child_out: *mut u64) -> i32;
    fn __silica_sys_native_proc_destroy(child: u64) -> i32;
    fn __silica_sys_native_raw_recv(ep: u64, mode: u32, ns: u64, badge: *mut u64, label: *mut u64, words: *mut u64) -> i32;
}

#[repr(C)]
struct Spawn {
    image_ptr: *const u8,
    image_len: usize,
    prepared_handle: u64,
    interp_ptr: *const u8,
    interp_len: usize,
    mem_bits: u8,
    aspace_bits: u8,
    space_bits: u8,
    stack_bits: u8,
    isolated: u32,
    id: u64,
    exit_ep: u64,
    fault_ep: u64,
    sched_cap: u64,
    sched_extra_ptr: *const u64,
    sched_extra_count: usize,
    grants_ptr: *const u8,
    grant_count: usize,
    args_ptr: *const u64,
    opts_ptr: *const u8,
    opts_len: usize,
}

const ID: u64 = 7;
const FAULT_BADGE: u64 = 1 << 62;

/// Start `image`: its handle, or the error number.
fn start(image: &[u8], ends_on: u64) -> Result<u64, i32> {
    let spec = Spawn {
        image_ptr: image.as_ptr(),
        image_len: image.len(),
        prepared_handle: 0,
        interp_ptr: core::ptr::null(),
        interp_len: 0,
        mem_bits: 21,
        aspace_bits: 0,
        space_bits: 0,
        stack_bits: 0,
        isolated: 0,
        id: ID,
        exit_ep: ends_on,
        fault_ep: ends_on,
        sched_cap: 0,
        sched_extra_ptr: core::ptr::null(),
        sched_extra_count: 0,
        grants_ptr: core::ptr::null(),
        grant_count: 0,
        args_ptr: core::ptr::null(),
        opts_ptr: core::ptr::null(),
        opts_len: 0,
    };
    let mut child = 0;
    // SAFETY: the image lives through the call, and empty lists are null with
    // no length, as the call allows.
    match unsafe { __silica_sys_native_proc_spawn_ex(&spec, &mut child) } {
        0 => Ok(child),
        e => Err(e),
    }
}

/// A program of one page that does what no program may, at its first
/// instruction.
fn faults_at_once() -> Vec<u8> {
    const AT: u64 = 0x40_0000;
    const CODE: u64 = 64 + 56;
    #[cfg(target_arch = "x86_64")]
    let (machine, instruction): (u16, &[u8]) = (62, &[0x0f, 0x0b]); // ud2
    #[cfg(target_arch = "aarch64")]
    let (machine, instruction): (u16, &[u8]) = (183, &[0; 4]); // udf #0
    let size = CODE + instruction.len() as u64;
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for half in [2u16, machine] {
        elf.extend(half.to_le_bytes());
    }
    elf.extend(1u32.to_le_bytes());
    for word in [AT + CODE, 64, 0] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 1, 64, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    // Loaded, readable and executable.
    for word in [1u32, 5] {
        elf.extend(word.to_le_bytes());
    }
    for word in [0, AT, AT, size, size, 4096] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend_from_slice(instruction);
    elf
}

pub fn run_checks(check: fn(&str, bool)) {
    const EBADF: i32 = 2;
    const ENOEXEC: i32 = 110;
    const ENDPOINT: u32 = 6;
    const FOREVER: u32 = 1;
    let image = faults_at_once();
    let mut ends_on = 0;
    // SAFETY: the slot goes to a local.
    let object = unsafe { __silica_sys_native_obj_new(ENDPOINT, 0, &mut ends_on) };
    check("what is no program is refused as that", start(b"not a program", ends_on) == Err(ENOEXEC));
    check("a program with nowhere to say it ended is refused", start(&image, 0) == Err(EBADF));
    let child = start(&image, ends_on);
    check("a program is started", child.is_ok());
    let (mut badge, mut label, mut words) = (0, 0, [0u64; 4]);
    // SAFETY: the message goes to locals; the endpoint and the child are this
    // function's own.
    unsafe {
        let heard = __silica_sys_native_raw_recv(ends_on, FOREVER, 0, &mut badge, &mut label, words.as_mut_ptr()) == 0;
        const INSTRUCTION_FAULT: u64 = 0xFFFF_0000_0000 + 2;
        check("its fault is heard, as its own", heard && badge == ID | FAULT_BADGE);
        check(
            "the child's first instruction faults without disclosing an address",
            label == INSTRUCTION_FAULT && words[0] == 0x40_0000 + 64 + 56 && words[1] == 0,
        );
        check("it is destroyed", child.is_ok_and(|c| __silica_sys_native_proc_destroy(c) == 0));
        __silica_sys_native_obj_destroy(object);
    }
}
