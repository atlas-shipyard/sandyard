//! System call numbers and seccomp lists for the supported processors, in one place.
//!
//! Both the wall helper (`src/bin/sandyard-wall.rs`) and the starter (`src/starter/sockets.rs`)
//! build their seccomp lists from [`CURRENT`], and the tests verify every number and answer
//! against the kernel headers. The wall helper includes this file directly, so it depends only on
//! `libc` and the standard library.

/// Audit architecture identifier for 64-bit x86 (also used by x32 programs).
pub const X86_64: u32 = 0xC000_003E;
/// Audit architecture identifier for 32-bit x86.
pub const I386: u32 = 0x4000_0003;
/// Added to the numbers of x86-64 by programs of the kind "x32".
pub const X32: u32 = 0x4000_0000;
/// Audit architecture identifier for 64-bit Arm (little-endian).
pub const AARCH64: u32 = 0xC000_00B7;
/// Audit architecture identifier for 32-bit Arm EABI (little-endian).
pub const ARM: u32 = 0x4000_0028;

/// Allowed system call verdict.
pub const ALLOWED: u32 = libc::SECCOMP_RET_ALLOW;
/// The answer of a kernel that has no keyrings, no `socketcall` or no `io_uring`. Programs know it
/// and go on without them, while some take "not permitted" for a failure and stop.
pub const NO_KEYRING: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
/// The answer to a call that would make a new mount. Programs that mount know it from a process
/// without the right.
pub const NOT_PERMITTED: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
/// The answer to a socket outside [`FAMILIES`], the one of a kernel that does not know the family.
/// Programs with another way go on.
pub const NO_FAMILY: u32 = libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32;
/// The answer of the starter's socket list, matching nono so that a program says the same as before.
pub const SOCKET_REFUSED: u32 = libc::SECCOMP_RET_ERRNO | libc::EACCES as u32;

/// `open_tree_attr`, since Linux 6.15 (not yet named by `libc` 0.2.191). Same number on all
/// supported processors and ABIs.
pub const OPEN_TREE_ATTR: u32 = 467;

/// The calls that make a mount which is not yet attached anywhere, with the same number on every
/// supported processor and ABI: `open_tree`, `fsopen`, `fspick` and `open_tree_attr`. Landlock
/// refuses only to attach a mount, so through these a yard in a user namespace of its own could
/// open its control group and change the modes and `user.*` attributes there, such as the one that
/// makes systemd-oomd spare a group. `fsmount` and `mount_setattr` need a descriptor from one of
/// these to reach a new mount, and are allowed.
pub const NEW_MOUNTS: [u32; 4] = [
    libc::SYS_open_tree as u32,
    libc::SYS_fsopen as u32,
    libc::SYS_fspick as u32,
    OPEN_TREE_ATTR,
];

/// The only kinds of socket in a yard, the same as in nono's own list. Not every other kind belongs
/// to a network namespace: `AF_VSOCK` reaches from a virtual machine to its host, and `AF_ALG` uses
/// keys of the kernel. So this names what is allowed, and a kind that Linux gets later is refused.
///
/// The kernel cuts the family to 32 bits, and the list reads the same 32. It cannot read what
/// `socketcall` of 32-bit x86 programs points to, so that call is refused as a whole. It cannot
/// see what a ring of `io_uring` does, which can make sockets too, so nobody gets a [`NEW_RING`].
/// It does not see a finished socket or ring that another process hands over.
pub const FAMILIES: [u32; 3] = [
    libc::AF_UNIX as u32,
    libc::AF_INET as u32,
    libc::AF_INET6 as u32,
];

/// `AF_UNIX`, refused by the starter's list when unconnected.
pub const UNIX: u32 = libc::AF_UNIX as u32;
/// The bits of the second argument to `socketpair` that hold the kind. The others are
/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK`.
pub const SOCKET_KIND_MASK: u32 = 0xf;

/// `io_uring_setup`, with the same number on every supported processor and ABI.
pub const NEW_RING: u32 = libc::SYS_io_uring_setup as u32;

pub const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
pub const AND: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
pub const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
pub const AT_LEAST: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
pub const ABOVE: u32 = libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K;
pub const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

/// System call numbers for one ABI (64-bit native or 32-bit compat) of a processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi {
    pub arch: u32,
    /// Bit masked out from the call number before matching (for x32 on x86-64).
    pub mask_bit: Option<u32>,
    pub socket: u32,
    pub socketpair: u32,
    /// Multiplexed socket call on 32-bit x86; absent on 32-bit Arm EABI and 64-bit ABIs.
    pub socketcall: Option<u32>,
    pub add_key: u32,
    pub request_key: u32,
    pub keyctl: u32,
}

/// Complete system call table for one processor (its native 64-bit ABI and 32-bit compat ABI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Processor {
    pub native: Abi,
    pub compat: Abi,
    pub new_mounts: [u32; 4],
    pub new_ring: u32,
}

/// 32-bit x86 numbers (`<asm/unistd_32.h>`), because `libc` holds only the compiled target's.
pub const I386_ABI: Abi = Abi {
    arch: I386,
    mask_bit: None,
    socket: 359,
    socketpair: 360,
    socketcall: Some(102),
    add_key: 286,
    request_key: 287,
    keyctl: 288,
};

/// 32-bit Arm EABI numbers (`arch/arm64/tools/syscall_32.tbl` / `<asm/unistd-eabi.h>`).
/// 32-bit Arm EABI has direct `socket` and `socketpair` calls and no `socketcall`.
pub const ARM_ABI: Abi = Abi {
    arch: ARM,
    mask_bit: None,
    socket: 281,
    socketpair: 288,
    socketcall: None,
    add_key: 309,
    request_key: 310,
    keyctl: 311,
};

/// Builds the native 64-bit ABI entry from `libc::SYS_*` of the compiled target.
const fn native_abi(arch: u32, mask_bit: Option<u32>) -> Abi {
    Abi {
        arch,
        mask_bit,
        socket: libc::SYS_socket as u32,
        socketpair: libc::SYS_socketpair as u32,
        socketcall: None,
        add_key: libc::SYS_add_key as u32,
        request_key: libc::SYS_request_key as u32,
        keyctl: libc::SYS_keyctl as u32,
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
pub const CURRENT: Processor = Processor {
    native: native_abi(X86_64, Some(X32)),
    compat: I386_ABI,
    new_mounts: NEW_MOUNTS,
    new_ring: NEW_RING,
};

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64"
))]
pub const CURRENT: Processor = Processor {
    native: native_abi(AARCH64, None),
    compat: ARM_ABI,
    new_mounts: NEW_MOUNTS,
    new_ring: NEW_RING,
};

#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ),
)))]
compile_error!("Sandyard has no table of system call numbers for this processor");

pub const MAX_WALL_LINES: usize = 29;
pub const MAX_SOCKETS_LINES: usize = 23;

/// Fixed-capacity seccomp BPF program built without heap allocation.
#[derive(Clone, Copy, Debug)]
pub struct Filter<const MAX: usize> {
    lines: [libc::sock_filter; MAX],
    len: usize,
}

impl<const MAX: usize> Filter<MAX> {
    const fn new() -> Self {
        Self {
            lines: [line(RETURN, 0, 0, 0); MAX],
            len: 0,
        }
    }

    const fn push(&mut self, instruction: libc::sock_filter) {
        assert!(self.len < MAX, "seccomp filter exceeds maximum length");
        self.lines[self.len] = instruction;
        self.len += 1;
    }

    pub const fn as_slice(&self) -> &[libc::sock_filter] {
        self.lines.split_at(self.len).0
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

const fn line(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    let code = code as u16;
    libc::sock_filter { code, jt, jf, k }
}

const fn assert_contiguous_keys(abi: &Abi) {
    assert!(
        abi.request_key == abi.add_key + 1 && abi.keyctl == abi.add_key + 2,
        "add_key, request_key and keyctl must be consecutive"
    );
}

/// Builds the wall helper's seccomp list from `table`.
///
/// Refuses `add_key`, `request_key` and `keyctl`, [`Processor::new_mounts`],
/// [`Processor::new_ring`], every `socket` and `socketpair` outside [`FAMILIES`], `socketcall`
/// when the compat ABI has it, and every call of an unknown processor type.
pub const fn wall_filter(table: &Processor) -> Filter<MAX_WALL_LINES> {
    assert!(
        table.native.socketcall.is_none(),
        "native 64-bit ABI has no socketcall"
    );
    assert!(
        table.compat.mask_bit.is_none(),
        "compat 32-bit ABI has no call-number mask bit"
    );
    assert_contiguous_keys(&table.native);
    assert_contiguous_keys(&table.compat);

    let m: u8 = if table.native.mask_bit.is_some() {
        1
    } else {
        0
    };
    let s: u8 = if table.compat.socketcall.is_some() {
        1
    } else {
        0
    };

    let mut f = Filter::new();
    // 0: load audit architecture
    f.push(line(LOAD, 4, 0, 0));
    // 1: native arch check (false -> compat arch check)
    f.push(line(EQUAL, table.native.arch, 0, 5 + m));
    // Native 64-bit ABI
    f.push(line(LOAD, 0, 0, 0));
    if let Some(bit) = table.native.mask_bit {
        f.push(line(AND, !bit, 0, 0));
    }
    f.push(line(EQUAL, table.native.socket, 10 + s, 0));
    f.push(line(EQUAL, table.native.socketpair, 9 + s, 0));
    f.push(line(AT_LEAST, table.native.add_key, 0, 13 + s));
    f.push(line(ABOVE, table.native.keyctl, 12 + s, 6 + s));
    // Compat 32-bit ABI (false -> NO_KEYRING)
    f.push(line(EQUAL, table.compat.arch, 0, 5 + s));
    f.push(line(LOAD, 0, 0, 0));
    f.push(line(EQUAL, table.compat.socket, 4 + s, 0));
    f.push(line(EQUAL, table.compat.socketpair, 3 + s, 0));
    if let Some(socketcall) = table.compat.socketcall {
        f.push(line(EQUAL, socketcall, 2, 0));
    }
    f.push(line(AT_LEAST, table.compat.add_key, 0, 7));
    f.push(line(ABOVE, table.compat.keyctl, 6, 0));
    f.push(line(RETURN, NO_KEYRING, 0, 0));
    // Both processor types, for a new socket.
    f.push(line(LOAD, 16, 0, 0));
    f.push(line(EQUAL, FAMILIES[0], 8, 0));
    f.push(line(EQUAL, FAMILIES[1], 7, 0));
    f.push(line(EQUAL, FAMILIES[2], 6, 0));
    f.push(line(RETURN, NO_FAMILY, 0, 0));
    // Both processor types, with the number of the call loaded.
    f.push(line(EQUAL, table.new_mounts[0], 5, 0));
    f.push(line(EQUAL, table.new_mounts[1], 4, 0));
    f.push(line(EQUAL, table.new_mounts[2], 3, 0));
    f.push(line(EQUAL, table.new_mounts[3], 2, 0));
    f.push(line(EQUAL, table.new_ring, 2, 0));
    f.push(line(RETURN, ALLOWED, 0, 0));
    f.push(line(RETURN, NOT_PERMITTED, 0, 0));
    f.push(line(RETURN, NO_KEYRING, 0, 0));
    f
}

/// Builds the starter's seccomp list from `table`.
///
/// Refuses every `AF_UNIX` `socket`, every `AF_UNIX` `socketpair` except `SOCK_STREAM` and
/// `SOCK_SEQPACKET`, `socketcall` when the compat ABI has it, and every call of an unknown
/// processor type.
pub const fn sockets_filter(table: &Processor) -> Filter<MAX_SOCKETS_LINES> {
    assert!(
        table.native.socketcall.is_none(),
        "native 64-bit ABI has no socketcall"
    );
    assert!(
        table.compat.mask_bit.is_none(),
        "compat 32-bit ABI has no call-number mask bit"
    );

    let m: u8 = if table.native.mask_bit.is_some() {
        1
    } else {
        0
    };
    let s: u8 = if table.compat.socketcall.is_some() {
        1
    } else {
        0
    };

    let mut f = Filter::new();
    // 0: load audit architecture
    f.push(line(LOAD, 4, 0, 0));
    // 1: native arch check (false -> compat arch check)
    f.push(line(EQUAL, table.native.arch, 0, 4 + m));
    // Native 64-bit ABI
    f.push(line(LOAD, 0, 0, 0));
    if let Some(bit) = table.native.mask_bit {
        f.push(line(AND, !bit, 0, 0));
    }
    f.push(line(EQUAL, table.native.socket, 6, 0));
    f.push(line(EQUAL, table.native.socketpair, 8 + s, 0));
    f.push(line(RETURN, ALLOWED, 0, 0));
    // Compat 32-bit ABI (false -> SOCKET_REFUSED)
    f.push(line(EQUAL, table.compat.arch, 0, 13 + s));
    f.push(line(LOAD, 0, 0, 0));
    f.push(line(EQUAL, table.compat.socket, 1, 0));
    f.push(line(
        EQUAL,
        table.compat.socketpair,
        3 + s,
        if s == 1 { 3 } else { 9 },
    ));
    // `socket`: no Unix socket at all.
    f.push(line(LOAD, 16, 0, 0));
    f.push(line(EQUAL, UNIX, 8 + s, 0));
    f.push(line(RETURN, ALLOWED, 0, 0));
    if let Some(socketcall) = table.compat.socketcall {
        f.push(line(EQUAL, socketcall, 7, 6));
    }
    // `socketpair`: only the two kinds that stay connected.
    f.push(line(LOAD, 16, 0, 0));
    f.push(line(EQUAL, UNIX, 0, 4));
    f.push(line(LOAD, 24, 0, 0));
    f.push(line(AND, SOCKET_KIND_MASK, 0, 0));
    f.push(line(EQUAL, libc::SOCK_STREAM as u32, 1, 0));
    f.push(line(EQUAL, libc::SOCK_SEQPACKET as u32, 0, 1));
    f.push(line(RETURN, ALLOWED, 0, 0));
    f.push(line(RETURN, SOCKET_REFUSED, 0, 0));
    f
}

pub const WALL_LEN: usize = wall_filter(&CURRENT).len();
pub const WALL_FILTER: [libc::sock_filter; WALL_LEN] = {
    let built = wall_filter(&CURRENT);
    let mut out = [line(RETURN, 0, 0, 0); WALL_LEN];
    let mut i = 0;
    while i < WALL_LEN {
        out[i] = built.lines[i];
        i += 1;
    }
    out
};

pub const SOCKETS_LEN: usize = sockets_filter(&CURRENT).len();
pub const SOCKETS_FILTER: [libc::sock_filter; SOCKETS_LEN] = {
    let built = sockets_filter(&CURRENT);
    let mut out = [line(RETURN, 0, 0, 0); SOCKETS_LEN];
    let mut i = 0;
    while i < SOCKETS_LEN {
        out[i] = built.lines[i];
        i += 1;
    }
    out
};
