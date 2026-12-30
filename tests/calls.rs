//! Verification of Sandyard's single system-call table and both seccomp lists (`src/calls.rs`).
//!
//! Checks:
//! - bit-for-bit identity of both PC lists against the original x86-64/x32/i386 BPF instructions
//!   written as plain numeric literals,
//! - every name, number, audit architecture ID, `seccomp_data` offset and 0..=5,000 verdict
//!   against the kernel's own C headers for every supported kind (including 32-bit Arm headers on
//!   a PC, requiring `__NR_open_tree_attr` from Linux 6.15 on, and failing on any missing header
//!   or name),
//! - planted Arm fault (Arm arch ID with PC numbers) turning all five open Arm64 calls and all
//!   four open 32-bit Arm calls red in the verifier's own diff list,
//! - real kernel calls outside and under each seccomp list alone across every supported width
//!   (keys, all four mount calls in a user namespace, rings, sockets, socket pairs and allowed
//!   neighbours),
//! - compile-time refusal for unknown processors and non-64-bit pointer widths such as x32.

#[path = "../src/bin/sandyard-wall.rs"]
#[allow(dead_code)]
mod wall_program;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sandyard::calls::{
    AARCH64, ALLOWED, ARM, ARM_ABI, Abi, CURRENT, FAMILIES, I386, I386_ABI, NEW_MOUNTS, NEW_RING,
    NO_FAMILY, NO_KEYRING, NOT_PERMITTED, OPEN_TREE_ATTR, Processor, SOCKET_REFUSED,
    SOCKETS_FILTER, UNIX, WALL_FILTER, X32, X86_64, sockets_filter, wall_filter,
};

fn raw_lines(lines: &[libc::sock_filter]) -> Vec<(u16, u8, u8, u32)> {
    lines.iter().map(|l| (l.code, l.jt, l.jf, l.k)).collect()
}

/// Independent BPF evaluator using plain kernel opcode numbers (`<linux/filter.h>`), matching
/// `seccomp_data` offsets on little-endian 64-bit Linux.
fn eval_bpf(
    lines: &[libc::sock_filter],
    processor: u32,
    call: u32,
    first: u32,
    second: u32,
) -> u32 {
    let (mut at, mut value) = (0usize, 0u32);
    loop {
        let line = lines[at];
        at += 1;
        let jump = match line.code {
            0x0020 => {
                // BPF_LD | BPF_W | BPF_ABS
                value = match line.k {
                    0 => call,
                    4 => processor,
                    16 => first,
                    24 => second,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
                continue;
            }
            0x0054 => {
                // BPF_ALU | BPF_AND | BPF_K
                value &= line.k;
                continue;
            }
            0x0006 => return line.k,   // BPF_RET | BPF_K
            0x0015 => value == line.k, // BPF_JMP | BPF_JEQ | BPF_K
            0x0035 => value >= line.k, // BPF_JMP | BPF_JGE | BPF_K
            0x0025 => value > line.k,  // BPF_JMP | BPF_JGT | BPF_K
            other => panic!("unexpected BPF opcode {other:#x}"),
        };
        at += usize::from(if jump { line.jt } else { line.jf });
    }
}

/// Exact original 29 BPF instructions of `src/bin/sandyard-wall.rs` (`REFUSED_CALLS`) on x86-64,
/// written as plain numeric literals with no names imported from `sandyard::calls`.
const ORIGINAL_PC_WALL: [(u16, u8, u8, u32); 29] = [
    (0x0020, 0, 0, 4),
    (0x0015, 0, 6, 0xC000_003E),
    (0x0020, 0, 0, 0),
    (0x0054, 0, 0, 0xBFFF_FFFF),
    (0x0015, 11, 0, 41),
    (0x0015, 10, 0, 53),
    (0x0035, 0, 14, 248),
    (0x0025, 13, 7, 250),
    (0x0015, 0, 6, 0x4000_0003),
    (0x0020, 0, 0, 0),
    (0x0015, 5, 0, 359),
    (0x0015, 4, 0, 360),
    (0x0015, 2, 0, 102),
    (0x0035, 0, 7, 286),
    (0x0025, 6, 0, 288),
    (0x0006, 0, 0, 0x0005_0026),
    (0x0020, 0, 0, 16),
    (0x0015, 8, 0, 1),
    (0x0015, 7, 0, 2),
    (0x0015, 6, 0, 10),
    (0x0006, 0, 0, 0x0005_0061),
    (0x0015, 5, 0, 428),
    (0x0015, 4, 0, 430),
    (0x0015, 3, 0, 433),
    (0x0015, 2, 0, 467),
    (0x0015, 2, 0, 425),
    (0x0006, 0, 0, 0x7FFF_0000),
    (0x0006, 0, 0, 0x0005_0001),
    (0x0006, 0, 0, 0x0005_0026),
];

/// Exact original 23 BPF instructions of `src/starter/sockets.rs` (`LINES`) on x86-64,
/// written as plain numeric literals with no names imported from `sandyard::calls`.
const ORIGINAL_PC_SOCKETS: [(u16, u8, u8, u32); 23] = [
    (0x0020, 0, 0, 4),
    (0x0015, 0, 5, 0xC000_003E),
    (0x0020, 0, 0, 0),
    (0x0054, 0, 0, 0xBFFF_FFFF),
    (0x0015, 6, 0, 41),
    (0x0015, 9, 0, 53),
    (0x0006, 0, 0, 0x7FFF_0000),
    (0x0015, 0, 14, 0x4000_0003),
    (0x0020, 0, 0, 0),
    (0x0015, 1, 0, 359),
    (0x0015, 4, 3, 360),
    (0x0020, 0, 0, 16),
    (0x0015, 9, 0, 1),
    (0x0006, 0, 0, 0x7FFF_0000),
    (0x0015, 7, 6, 102),
    (0x0020, 0, 0, 16),
    (0x0015, 0, 4, 1),
    (0x0020, 0, 0, 24),
    (0x0054, 0, 0, 0x0000_000F),
    (0x0015, 1, 0, 1),
    (0x0015, 0, 1, 5),
    (0x0006, 0, 0, 0x7FFF_0000),
    (0x0006, 0, 0, 0x0005_000D),
];

fn pc_table() -> Processor {
    Processor {
        native: Abi {
            arch: X86_64,
            mask_bit: Some(X32),
            socket: 41,
            socketpair: 53,
            socketcall: None,
            add_key: 248,
            request_key: 249,
            keyctl: 250,
        },
        compat: I386_ABI,
        new_mounts: [428, 430, 433, 467],
        new_ring: 425,
    }
}

#[test]
fn pc_lists_match_today_bit_for_bit() {
    let pc = pc_table();
    let built_wall = wall_filter(&pc);
    let built_sockets = sockets_filter(&pc);
    assert_eq!(raw_lines(built_wall.as_slice()), ORIGINAL_PC_WALL);
    assert_eq!(raw_lines(built_sockets.as_slice()), ORIGINAL_PC_SOCKETS);

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(raw_lines(&WALL_FILTER), ORIGINAL_PC_WALL);
        assert_eq!(raw_lines(&wall_program::REFUSED_CALLS), ORIGINAL_PC_WALL);
        assert_eq!(raw_lines(&SOCKETS_FILTER), ORIGINAL_PC_SOCKETS);
    }
}

// ---------------------------------------------------------------------------
// Kernel header extraction and comparison
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HeaderNumbers {
    kind: &'static str,
    arch: u32,
    mask_bit: Option<u32>,
    socket: u32,
    socketpair: u32,
    socketcall: Option<u32>,
    add_key: u32,
    request_key: u32,
    keyctl: u32,
    io_uring_setup: u32,
    open_tree: u32,
    fsopen: u32,
    fspick: u32,
    open_tree_attr: Option<u32>,
    af_unix: u32,
    af_inet: u32,
    af_inet6: u32,
    sock_stream: u32,
    sock_seqpacket: u32,
}

impl HeaderNumbers {
    fn open_tree_attr_or_known(&self) -> u32 {
        self.open_tree_attr.unwrap_or(OPEN_TREE_ATTR)
    }
}

struct HeaderSpec {
    kind: &'static str,
    header_include: &'static str,
    pre_define: &'static str,
    arch_macro: &'static str,
    has_x32_bit: bool,
    has_socketcall: bool,
    forbid_socketcall: bool,
}

fn parse_header_probe_output(
    kind: &'static str,
    stdout: &str,
    has_x32_bit: bool,
    has_socketcall: bool,
) -> HeaderNumbers {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("unexpected line from header probe ({kind}): {line}"));
        map.insert(k.to_owned(), v.to_owned());
    }
    let get = |key: &str| -> u32 {
        map.get(key)
            .unwrap_or_else(|| panic!("missing key {key} in header probe for {kind}"))
            .parse()
            .unwrap_or_else(|e| panic!("bad u32 for {key} in {kind}: {e}"))
    };
    assert_eq!(get("off_nr"), 0, "seccomp_data.nr offset");
    assert_eq!(get("off_arch"), 4, "seccomp_data.arch offset");
    assert_eq!(get("off_arg0"), 16, "seccomp_data.args[0] offset");
    assert_eq!(get("off_arg1"), 24, "seccomp_data.args[1] offset");

    let open_tree_attr = match map.get("open_tree_attr").map(String::as_str) {
        Some("before_6_15") => {
            let ver = get("linux_version_code");
            let min = get("min_6_15");
            assert!(
                ver < min,
                "__NR_open_tree_attr missing for {kind} despite LINUX_VERSION_CODE {ver:#x} >= {min:#x}"
            );
            println!(
                "note: {kind} headers are Linux {}.{}.{} (< 6.15), so __NR_open_tree_attr is not in the header yet",
                (ver >> 16) & 0xff,
                (ver >> 8) & 0xff,
                ver & 0xff,
            );
            None
        }
        Some(n) => Some(n.parse().expect("numeric __NR_open_tree_attr")),
        None => panic!("missing open_tree_attr output for {kind}"),
    };

    let mask_bit = has_x32_bit.then(|| get("x32_bit"));
    // In `<asm/unistd_x32.h>`, every `__NR_*` already includes `__X32_SYSCALL_BIT`.
    let strip = |n: u32| match mask_bit {
        Some(bit) => {
            assert_ne!(n & bit, 0, "{kind} number {n:#x} lacks x32 bit");
            n & !bit
        }
        None => n,
    };

    HeaderNumbers {
        kind,
        arch: get("arch"),
        mask_bit,
        socket: strip(get("socket")),
        socketpair: strip(get("socketpair")),
        socketcall: has_socketcall.then(|| get("socketcall")),
        add_key: strip(get("add_key")),
        request_key: strip(get("request_key")),
        keyctl: strip(get("keyctl")),
        io_uring_setup: strip(get("io_uring_setup")),
        open_tree: strip(get("open_tree")),
        fsopen: strip(get("fsopen")),
        fspick: strip(get("fspick")),
        open_tree_attr: open_tree_attr.map(strip),
        af_unix: get("af_unix"),
        af_inet: get("af_inet"),
        af_inet6: get("af_inet6"),
        sock_stream: get("sock_stream"),
        sock_seqpacket: get("sock_seqpacket"),
    }
}

fn compile_and_read_headers(dir: &Path, spec: &HeaderSpec) -> HeaderNumbers {
    let mut source = String::from(
        r#"#include <linux/audit.h>
#include <linux/seccomp.h>
#include <linux/version.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>
"#,
    );
    if !spec.pre_define.is_empty() {
        source.push_str(spec.pre_define);
        source.push('\n');
    }
    source.push_str(&format!(
        r#"#include {header}

#ifndef {arch}
#error "missing {arch}"
#endif
#ifndef __NR_socket
#error "missing __NR_socket"
#endif
#ifndef __NR_socketpair
#error "missing __NR_socketpair"
#endif
#ifndef __NR_add_key
#error "missing __NR_add_key"
#endif
#ifndef __NR_request_key
#error "missing __NR_request_key"
#endif
#ifndef __NR_keyctl
#error "missing __NR_keyctl"
#endif
#ifndef __NR_io_uring_setup
#error "missing __NR_io_uring_setup"
#endif
#ifndef __NR_open_tree
#error "missing __NR_open_tree"
#endif
#ifndef __NR_fsopen
#error "missing __NR_fsopen"
#endif
#ifndef __NR_fspick
#error "missing __NR_fspick"
#endif
"#,
        header = spec.header_include,
        arch = spec.arch_macro,
    ));
    if spec.has_x32_bit {
        source
            .push_str("#ifndef __X32_SYSCALL_BIT\n#error \"missing __X32_SYSCALL_BIT\"\n#endif\n");
    }
    if spec.has_socketcall {
        source.push_str("#ifndef __NR_socketcall\n#error \"missing __NR_socketcall\"\n#endif\n");
    }
    if spec.forbid_socketcall {
        source.push_str(
            "#ifdef __NR_socketcall\n#error \"unexpected __NR_socketcall in 32-bit Arm EABI\"\n#endif\n",
        );
    }
    source.push_str(
        r#"#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#ifndef __NR_open_tree_attr
#error "missing __NR_open_tree_attr on Linux >= 6.15 headers"
#endif
#endif

int main(void) {
    printf("linux_version_code=%u\n", (unsigned)LINUX_VERSION_CODE);
    printf("min_6_15=%u\n", (unsigned)KERNEL_VERSION(6, 15, 0));
    printf("off_nr=%zu\n", offsetof(struct seccomp_data, nr));
    printf("off_arch=%zu\n", offsetof(struct seccomp_data, arch));
    printf("off_arg0=%zu\n", offsetof(struct seccomp_data, args[0]));
    printf("off_arg1=%zu\n", offsetof(struct seccomp_data, args[1]));
    printf("arch=%u\n", (unsigned)"#,
    );
    source.push_str(spec.arch_macro);
    source.push_str(");\n");
    if spec.has_x32_bit {
        source.push_str("    printf(\"x32_bit=%u\\n\", (unsigned)__X32_SYSCALL_BIT);\n");
    }
    source.push_str(
        r#"    printf("socket=%u\n", (unsigned)__NR_socket);
    printf("socketpair=%u\n", (unsigned)__NR_socketpair);
    printf("add_key=%u\n", (unsigned)__NR_add_key);
    printf("request_key=%u\n", (unsigned)__NR_request_key);
    printf("keyctl=%u\n", (unsigned)__NR_keyctl);
    printf("io_uring_setup=%u\n", (unsigned)__NR_io_uring_setup);
    printf("open_tree=%u\n", (unsigned)__NR_open_tree);
    printf("fsopen=%u\n", (unsigned)__NR_fsopen);
    printf("fspick=%u\n", (unsigned)__NR_fspick);
#ifdef __NR_open_tree_attr
    printf("open_tree_attr=%u\n", (unsigned)__NR_open_tree_attr);
#else
    printf("open_tree_attr=before_6_15\n");
#endif
    printf("af_unix=%u\n", (unsigned)AF_UNIX);
    printf("af_inet=%u\n", (unsigned)AF_INET);
    printf("af_inet6=%u\n", (unsigned)AF_INET6);
    printf("sock_stream=%u\n", (unsigned)SOCK_STREAM);
    printf("sock_seqpacket=%u\n", (unsigned)SOCK_SEQPACKET);
"#,
    );
    if spec.has_socketcall {
        source.push_str("    printf(\"socketcall=%u\\n\", (unsigned)__NR_socketcall);\n");
    }
    source.push_str("    return 0;\n}\n");

    let c_path = dir.join(format!("headers_{}.c", spec.kind));
    let bin_path = dir.join(format!("headers_{}", spec.kind));
    fs::write(&c_path, source).unwrap();

    let compiled = Command::new("cc")
        .args(["-Wall", "-Werror", "-o"])
        .arg(&bin_path)
        .arg(&c_path)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "cannot run cc to verify kernel headers for {}: {e}",
                spec.kind
            )
        });
    assert!(
        compiled.status.success(),
        "kernel header check for {} failed to compile (missing header or syscall name):\n{}{}",
        spec.kind,
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let ran = Command::new(&bin_path).output().unwrap();
    assert!(
        ran.status.success(),
        "header probe for {} failed: {}",
        spec.kind,
        String::from_utf8_lossy(&ran.stderr)
    );
    let stdout = String::from_utf8(ran.stdout).unwrap();
    parse_header_probe_output(spec.kind, &stdout, spec.has_x32_bit, spec.has_socketcall)
}

/// Reads 32-bit Arm EABI kernel UAPI headers (`linux-libc-dev-armhf-cross`) in two stages so
/// that installing `gcc-arm-linux-gnueabihf` (which adds armhf glibc headers in the same folder)
/// never collides with the host compiler's `<stdio.h>` or `<sys/socket.h>`.
fn read_arm32_headers(dir: &Path) -> HeaderNumbers {
    let arm32_dir = [
        "/usr/arm-linux-gnueabihf/include",
        "/usr/include/arm-linux-gnueabihf",
    ]
    .into_iter()
    .find(|d| Path::new(d).join("asm/unistd.h").is_file())
    .expect(
        "missing 32-bit Arm kernel headers (<asm/unistd.h> in /usr/arm-linux-gnueabihf/include or /usr/include/arm-linux-gnueabihf); install linux-libc-dev-armhf-cross",
    );

    // Stage 1: preprocess ONLY kernel UAPI headers (`<asm/unistd.h>`, `<linux/version.h>`) with
    // `-nostdinc` so armhf glibc headers (`gnu/stubs-soft.h`, etc.) are never touched.
    let extract_c = dir.join("arm32_extract.c");
    let nrs_h = dir.join("arm32_nrs.h");
    fs::write(
        &extract_c,
        r#"#define __ARM_EABI__ 1
#include <asm/unistd.h>
#include <linux/version.h>

#ifndef __NR_socket
#error "missing __NR_socket"
#endif
#ifndef __NR_socketpair
#error "missing __NR_socketpair"
#endif
#ifndef __NR_add_key
#error "missing __NR_add_key"
#endif
#ifndef __NR_request_key
#error "missing __NR_request_key"
#endif
#ifndef __NR_keyctl
#error "missing __NR_keyctl"
#endif
#ifndef __NR_io_uring_setup
#error "missing __NR_io_uring_setup"
#endif
#ifndef __NR_open_tree
#error "missing __NR_open_tree"
#endif
#ifndef __NR_fsopen
#error "missing __NR_fsopen"
#endif
#ifndef __NR_fspick
#error "missing __NR_fspick"
#endif
#ifdef __NR_socketcall
#error "unexpected __NR_socketcall in 32-bit Arm EABI"
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#ifndef __NR_open_tree_attr
#error "missing __NR_open_tree_attr on Linux >= 6.15 headers"
#endif
#endif

static const unsigned ARM_LINUX_VERSION_CODE = LINUX_VERSION_CODE;
static const unsigned ARM_MIN_6_15 = KERNEL_VERSION(6, 15, 0);
static const unsigned ARM_NR_socket = __NR_socket;
static const unsigned ARM_NR_socketpair = __NR_socketpair;
static const unsigned ARM_NR_add_key = __NR_add_key;
static const unsigned ARM_NR_request_key = __NR_request_key;
static const unsigned ARM_NR_keyctl = __NR_keyctl;
static const unsigned ARM_NR_io_uring_setup = __NR_io_uring_setup;
static const unsigned ARM_NR_open_tree = __NR_open_tree;
static const unsigned ARM_NR_fsopen = __NR_fsopen;
static const unsigned ARM_NR_fspick = __NR_fspick;
#ifdef __NR_open_tree_attr
static const int ARM_HAS_open_tree_attr = 1;
static const unsigned ARM_NR_open_tree_attr = __NR_open_tree_attr;
#else
static const int ARM_HAS_open_tree_attr = 0;
static const unsigned ARM_NR_open_tree_attr = 0;
#endif
"#,
    )
    .unwrap();

    let mut pre = Command::new("cc");
    pre.args(["-E", "-P", "-nostdinc", "-isystem", arm32_dir]);
    if !Path::new(arm32_dir).join("linux/version.h").is_file() {
        pre.args(["-isystem", "/usr/include"]);
    }
    pre.arg("-o").arg(&nrs_h).arg(&extract_c);
    let pre_out = pre
        .output()
        .unwrap_or_else(|e| panic!("cannot run cc preprocessor for 32-bit Arm headers: {e}"));
    assert!(
        pre_out.status.success(),
        "32-bit Arm kernel header preprocessing failed:\n{}{}",
        String::from_utf8_lossy(&pre_out.stdout),
        String::from_utf8_lossy(&pre_out.stderr),
    );

    // Stage 2: compile with plain host headers (no `-isystem` pointing at armhf glibc) to read
    // `AUDIT_ARCH_ARM`, `seccomp_data` offsets, and the preprocessed 32-bit Arm numbers.
    let probe_c = dir.join("headers_arm.c");
    let probe_bin = dir.join("headers_arm");
    fs::write(
        &probe_c,
        r#"#include <linux/audit.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>
#include "arm32_nrs.h"

#ifndef AUDIT_ARCH_ARM
#error "missing AUDIT_ARCH_ARM"
#endif

int main(void) {
    printf("linux_version_code=%u\n", ARM_LINUX_VERSION_CODE);
    printf("min_6_15=%u\n", ARM_MIN_6_15);
    printf("off_nr=%zu\n", offsetof(struct seccomp_data, nr));
    printf("off_arch=%zu\n", offsetof(struct seccomp_data, arch));
    printf("off_arg0=%zu\n", offsetof(struct seccomp_data, args[0]));
    printf("off_arg1=%zu\n", offsetof(struct seccomp_data, args[1]));
    printf("arch=%u\n", (unsigned)AUDIT_ARCH_ARM);
    printf("socket=%u\n", ARM_NR_socket);
    printf("socketpair=%u\n", ARM_NR_socketpair);
    printf("add_key=%u\n", ARM_NR_add_key);
    printf("request_key=%u\n", ARM_NR_request_key);
    printf("keyctl=%u\n", ARM_NR_keyctl);
    printf("io_uring_setup=%u\n", ARM_NR_io_uring_setup);
    printf("open_tree=%u\n", ARM_NR_open_tree);
    printf("fsopen=%u\n", ARM_NR_fsopen);
    printf("fspick=%u\n", ARM_NR_fspick);
    if (ARM_HAS_open_tree_attr) {
        printf("open_tree_attr=%u\n", ARM_NR_open_tree_attr);
    } else {
        printf("open_tree_attr=before_6_15\n");
    }
    printf("af_unix=%u\n", (unsigned)AF_UNIX);
    printf("af_inet=%u\n", (unsigned)AF_INET);
    printf("af_inet6=%u\n", (unsigned)AF_INET6);
    printf("sock_stream=%u\n", (unsigned)SOCK_STREAM);
    printf("sock_seqpacket=%u\n", (unsigned)SOCK_SEQPACKET);
    return 0;
}
"#,
    )
    .unwrap();

    let compiled = Command::new("cc")
        .args(["-Wall", "-Werror", "-I"])
        .arg(dir)
        .arg("-o")
        .arg(&probe_bin)
        .arg(&probe_c)
        .output()
        .unwrap_or_else(|e| panic!("cannot run cc for 32-bit Arm header probe: {e}"));
    assert!(
        compiled.status.success(),
        "32-bit Arm header probe failed to compile:\n{}{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let ran = Command::new(&probe_bin).output().unwrap();
    assert!(
        ran.status.success(),
        "32-bit Arm header probe failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let stdout = String::from_utf8(ran.stdout).unwrap();
    parse_header_probe_output("arm", &stdout, false, false)
}

fn read_arm_headers(dir: &Path) -> (HeaderNumbers, HeaderNumbers) {
    let arm64 = compile_and_read_headers(
        dir,
        &HeaderSpec {
            kind: "aarch64",
            header_include: if cfg!(target_arch = "aarch64") {
                "<asm/unistd.h>"
            } else {
                "<asm-generic/unistd.h>"
            },
            pre_define: "",
            arch_macro: "AUDIT_ARCH_AARCH64",
            has_x32_bit: false,
            has_socketcall: false,
            forbid_socketcall: true,
        },
    );
    let arm32 = read_arm32_headers(dir);
    (arm64, arm32)
}

#[cfg(target_arch = "x86_64")]
fn read_all_headers(dir: &Path) -> (Vec<HeaderNumbers>, HeaderNumbers, HeaderNumbers) {
    let host = vec![
        compile_and_read_headers(
            dir,
            &HeaderSpec {
                kind: "x86_64",
                header_include: "<asm/unistd_64.h>",
                pre_define: "",
                arch_macro: "AUDIT_ARCH_X86_64",
                has_x32_bit: false,
                has_socketcall: false,
                forbid_socketcall: false,
            },
        ),
        compile_and_read_headers(
            dir,
            &HeaderSpec {
                kind: "x32",
                header_include: "<asm/unistd.h>",
                pre_define: "#ifdef _ASM_X86_UNISTD_H\n#error \"asm/unistd.h already included\"\n#endif\n#define __ILP32__ 1",
                arch_macro: "AUDIT_ARCH_X86_64",
                has_x32_bit: true,
                has_socketcall: false,
                forbid_socketcall: false,
            },
        ),
        compile_and_read_headers(
            dir,
            &HeaderSpec {
                kind: "i386",
                header_include: "<asm/unistd_32.h>",
                pre_define: "",
                arch_macro: "AUDIT_ARCH_I386",
                has_x32_bit: false,
                has_socketcall: true,
                forbid_socketcall: false,
            },
        ),
    ];
    let (arm64, arm32) = read_arm_headers(dir);
    (host, arm64, arm32)
}

#[cfg(target_arch = "aarch64")]
fn read_all_headers(dir: &Path) -> (Vec<HeaderNumbers>, HeaderNumbers, HeaderNumbers) {
    let (arm64, arm32) = read_arm_headers(dir);
    (vec![arm64.clone(), arm32.clone()], arm64, arm32)
}

/// Checks one table's fields against the header numbers of its kinds, collecting every difference.
fn check_table_matches_headers(table: &Processor, kinds: &[HeaderNumbers]) -> Vec<String> {
    let mut diffs = Vec::new();
    for h in kinds {
        let abi = if h.arch == table.native.arch {
            if let Some(bit) = h.mask_bit
                && table.native.mask_bit != Some(bit)
            {
                diffs.push(format!(
                    "{}: mask_bit {:?} != header {bit:#x}",
                    h.kind, table.native.mask_bit
                ));
            }
            &table.native
        } else if h.arch == table.compat.arch {
            &table.compat
        } else {
            diffs.push(format!(
                "{}: header arch {:#x} matches neither native {:#x} nor compat {:#x}",
                h.kind, h.arch, table.native.arch, table.compat.arch
            ));
            continue;
        };
        for (name, got, want) in [
            ("socket", abi.socket, h.socket),
            ("socketpair", abi.socketpair, h.socketpair),
            ("add_key", abi.add_key, h.add_key),
            ("request_key", abi.request_key, h.request_key),
            ("keyctl", abi.keyctl, h.keyctl),
            ("io_uring_setup", table.new_ring, h.io_uring_setup),
            ("open_tree", table.new_mounts[0], h.open_tree),
            ("fsopen", table.new_mounts[1], h.fsopen),
            ("fspick", table.new_mounts[2], h.fspick),
            (
                "open_tree_attr",
                table.new_mounts[3],
                h.open_tree_attr_or_known(),
            ),
        ] {
            if got != want {
                diffs.push(format!("{}: {name} table={got} != header={want}", h.kind));
            }
        }
        if abi.socketcall != h.socketcall {
            diffs.push(format!(
                "{}: socketcall {:?} != header {:?}",
                h.kind, abi.socketcall, h.socketcall
            ));
        }
        if FAMILIES != [h.af_unix, h.af_inet, h.af_inet6] {
            diffs.push(format!(
                "{}: FAMILIES {FAMILIES:?} != [{}, {}, {}]",
                h.kind, h.af_unix, h.af_inet, h.af_inet6
            ));
        }
        if UNIX != h.af_unix {
            diffs.push(format!("{}: UNIX {UNIX} != {}", h.kind, h.af_unix));
        }
    }
    diffs
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FilterDiff {
    list: &'static str,
    kind: &'static str,
    call: u32,
    family: u32,
    sock_type: u32,
    got: u32,
    want: u32,
}

/// Checks `wall_lines` and `sock_lines` over every call number 0..=5,000 against header truth,
/// returning every difference rather than stopping at the first mismatch.
fn check_filters_against_headers(
    wall_lines: &[libc::sock_filter],
    sock_lines: &[libc::sock_filter],
    kinds: &[HeaderNumbers],
) -> Vec<FilterDiff> {
    let mut diffs = Vec::new();
    let vsock = libc::AF_VSOCK as u32;
    let allowed_families = [FAMILIES[0], FAMILIES[1], FAMILIES[2]];
    let flags = [
        0u32,
        libc::SOCK_CLOEXEC as u32,
        libc::SOCK_NONBLOCK as u32,
        !0xf,
    ];

    for h in kinds {
        let bit = h.mask_bit.unwrap_or(0);
        let keys = [h.add_key, h.request_key, h.keyctl];
        let mounts = [h.open_tree, h.fsopen, h.fspick, h.open_tree_attr_or_known()];
        let sockets = [h.socket, h.socketpair];

        for n in 0..=5000u32 {
            let call = n | bit;
            let is_key = keys.contains(&n) || n == h.io_uring_setup || h.socketcall == Some(n);
            let is_mount = mounts.contains(&n);
            let is_socket = sockets.contains(&n);

            // Wall filter check for both forbidden family (AF_VSOCK) and allowed family (AF_INET).
            for (family, sock_answer) in [(vsock, NO_FAMILY), (h.af_inet, ALLOWED)] {
                let want = if is_key {
                    NO_KEYRING
                } else if is_mount {
                    NOT_PERMITTED
                } else if is_socket {
                    sock_answer
                } else {
                    ALLOWED
                };
                let got = eval_bpf(wall_lines, h.arch, call, family, 0);
                if got != want {
                    diffs.push(FilterDiff {
                        list: "wall",
                        kind: h.kind,
                        call: n,
                        family,
                        sock_type: 0,
                        got,
                        want,
                    });
                }
            }

            // Starter sockets filter check for every call 0..=5000.
            if n == h.socket {
                for family in 0..=64u32 {
                    let want = if family == h.af_unix {
                        SOCKET_REFUSED
                    } else {
                        ALLOWED
                    };
                    let got = eval_bpf(sock_lines, h.arch, call, family, h.sock_stream);
                    if got != want {
                        diffs.push(FilterDiff {
                            list: "sockets",
                            kind: h.kind,
                            call: n,
                            family,
                            sock_type: h.sock_stream,
                            got,
                            want,
                        });
                    }
                }
            } else if n == h.socketpair {
                for kind in 0..16u32 {
                    for flag in flags {
                        let ty = kind | flag;
                        let stays = kind == h.sock_stream || kind == h.sock_seqpacket;
                        let want = if stays { ALLOWED } else { SOCKET_REFUSED };
                        let got = eval_bpf(sock_lines, h.arch, call, h.af_unix, ty);
                        if got != want {
                            diffs.push(FilterDiff {
                                list: "sockets",
                                kind: h.kind,
                                call: n,
                                family: h.af_unix,
                                sock_type: ty,
                                got,
                                want,
                            });
                        }
                        let got_inet = eval_bpf(sock_lines, h.arch, call, h.af_inet, ty);
                        if got_inet != ALLOWED {
                            diffs.push(FilterDiff {
                                list: "sockets",
                                kind: h.kind,
                                call: n,
                                family: h.af_inet,
                                sock_type: ty,
                                got: got_inet,
                                want: ALLOWED,
                            });
                        }
                    }
                }
            } else {
                let want = if h.socketcall == Some(n) {
                    SOCKET_REFUSED
                } else {
                    ALLOWED
                };
                let got = eval_bpf(sock_lines, h.arch, call, h.af_unix, h.sock_stream);
                if got != want {
                    diffs.push(FilterDiff {
                        list: "sockets",
                        kind: h.kind,
                        call: n,
                        family: h.af_unix,
                        sock_type: h.sock_stream,
                        got,
                        want,
                    });
                }
            }
        }

        // Check every family 0..=64 on socket and socketpair for the wall filter.
        for sock_call in sockets {
            for family in 0..=64u32 {
                let want = if allowed_families.contains(&family) {
                    ALLOWED
                } else {
                    NO_FAMILY
                };
                let got = eval_bpf(wall_lines, h.arch, sock_call | bit, family, 0);
                if got != want {
                    diffs.push(FilterDiff {
                        list: "wall",
                        kind: h.kind,
                        call: sock_call,
                        family,
                        sock_type: 0,
                        got,
                        want,
                    });
                }
            }
        }
    }

    // Unknown processor IDs must always be refused by both lists.
    let known_arches: Vec<u32> = kinds.iter().map(|h| h.arch).collect();
    for unknown in [
        0u32,
        u32::MAX,
        X86_64,
        I386,
        AARCH64,
        ARM,
        0xC000_00F3, // AUDIT_ARCH_RISCV64
        0x0000_0028, // AUDIT_ARCH_ARMEB
        0x8000_00B7, // AUDIT_ARCH_AARCH64EB
    ] {
        if known_arches.contains(&unknown) {
            continue;
        }
        for call in [0u32, 1, 41, 198, 219, 250, 281, 309, 425, 428, 5000] {
            let got_wall = eval_bpf(wall_lines, unknown, call, FAMILIES[1], 0);
            if got_wall != NO_KEYRING {
                diffs.push(FilterDiff {
                    list: "wall",
                    kind: "unknown",
                    call,
                    family: FAMILIES[1],
                    sock_type: 0,
                    got: got_wall,
                    want: NO_KEYRING,
                });
            }
            let got_sock = eval_bpf(sock_lines, unknown, call, FAMILIES[1], 1);
            if got_sock != SOCKET_REFUSED {
                diffs.push(FilterDiff {
                    list: "sockets",
                    kind: "unknown",
                    call,
                    family: FAMILIES[1],
                    sock_type: 1,
                    got: got_sock,
                    want: SOCKET_REFUSED,
                });
            }
        }
    }
    diffs
}

fn assert_table_matches_headers(table: &Processor, kinds: &[HeaderNumbers]) {
    let diffs = check_table_matches_headers(table, kinds);
    assert!(
        diffs.is_empty(),
        "table mismatches against kernel headers:\n{}",
        diffs.join("\n")
    );
}

fn assert_filters_match_headers(
    wall_lines: &[libc::sock_filter],
    sock_lines: &[libc::sock_filter],
    kinds: &[HeaderNumbers],
) {
    let diffs = check_filters_against_headers(wall_lines, sock_lines, kinds);
    assert!(
        diffs.is_empty(),
        "filter mismatches against kernel headers ({} total, showing up to 10): {:?}",
        diffs.len(),
        &diffs[..diffs.len().min(10)]
    );
}

fn arm_table_from_headers(arm64_headers: &HeaderNumbers) -> Processor {
    Processor {
        native: Abi {
            arch: AARCH64,
            mask_bit: None,
            socket: arm64_headers.socket,
            socketpair: arm64_headers.socketpair,
            socketcall: None,
            add_key: arm64_headers.add_key,
            request_key: arm64_headers.request_key,
            keyctl: arm64_headers.keyctl,
        },
        compat: ARM_ABI,
        new_mounts: NEW_MOUNTS,
        new_ring: NEW_RING,
    }
}

/// Planted Arm fault: Arm64 + 32-bit Arm processor IDs paired with PC syscall numbers.
/// Proves that the verifier collects all differences and specifically flags all five open Arm64
/// calls (`socket`, `socketpair`, `add_key`, `request_key`, `keyctl`) and all four open 32-bit
/// Arm calls (`socket`, `add_key`, `request_key`, `keyctl`; `socketpair` 288 collides with i386
/// `keyctl` and returns `NO_KEYRING`) as "allowed, must be refused", while shared calls stay
/// unchanged and the real Arm table passes with zero diffs.
#[test]
fn planted_arm_fault_turns_keys_and_sockets_red() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (arm64_headers, arm32_headers) = read_arm_headers(dir.path());
    let both_arm = [arm64_headers.clone(), arm32_headers.clone()];

    let pc = pc_table();
    let faulty = Processor {
        native: Abi {
            arch: AARCH64,
            mask_bit: None,
            ..pc.native
        },
        compat: Abi {
            arch: ARM,
            socketcall: None,
            ..pc.compat
        },
        new_mounts: pc.new_mounts,
        new_ring: pc.new_ring,
    };
    let faulty_wall = wall_filter(&faulty);
    let faulty_sock = sockets_filter(&faulty);

    let table_diffs = check_table_matches_headers(&faulty, &both_arm);
    assert!(
        table_diffs.iter().any(|d| d.starts_with("aarch64:")),
        "table check must report aarch64 diffs: {table_diffs:?}"
    );
    assert!(
        table_diffs.iter().any(|d| d.starts_with("arm:")),
        "table check must report 32-bit arm diffs: {table_diffs:?}"
    );

    let diffs =
        check_filters_against_headers(faulty_wall.as_slice(), faulty_sock.as_slice(), &both_arm);

    // Demand that the verifier's own diff list reports EXACTLY the five open Arm64 calls
    // (`socket`, `socketpair`, `add_key`, `request_key`, `keyctl`) as `ALLOWED` instead of
    // refused under `wall`. On 32-bit Arm, `socket` (281) and the three key calls (309..=311) are
    // open, while `socketpair` (288) collides with i386 `keyctl` (286..=288) and returns
    // `NO_KEYRING` instead of `NO_FAMILY` / `ALLOWED`.
    let open_wall_calls = |kind: &str| -> BTreeSet<u32> {
        diffs
            .iter()
            .filter(|d| d.list == "wall" && d.kind == kind && d.got == ALLOWED && d.want != ALLOWED)
            .map(|d| d.call)
            .collect()
    };
    assert_eq!(
        open_wall_calls("aarch64"),
        BTreeSet::from([
            arm64_headers.socket,
            arm64_headers.socketpair,
            arm64_headers.add_key,
            arm64_headers.request_key,
            arm64_headers.keyctl,
        ]),
        "verifier must flag all five open Arm64 calls in wall filter"
    );
    assert_eq!(
        open_wall_calls("arm"),
        BTreeSet::from([
            arm32_headers.socket,
            arm32_headers.add_key,
            arm32_headers.request_key,
            arm32_headers.keyctl,
        ]),
        "verifier must flag all four open 32-bit Arm calls in wall filter"
    );

    // Check exact expected verdicts for each open call in both wall and sockets filters.
    for h in &both_arm {
        for key_call in [h.add_key, h.request_key, h.keyctl] {
            assert!(
                diffs.iter().any(|d| d.list == "wall"
                    && d.kind == h.kind
                    && d.call == key_call
                    && d.got == ALLOWED
                    && d.want == NO_KEYRING),
                "missing open key diff for {} call {key_call}",
                h.kind
            );
        }
        for sock_call in [h.socket, h.socketpair] {
            let expected_got = if h.kind == "arm" && sock_call == arm32_headers.socketpair {
                NO_KEYRING
            } else {
                ALLOWED
            };
            assert!(
                diffs.iter().any(|d| d.list == "wall"
                    && d.kind == h.kind
                    && d.call == sock_call
                    && d.family == libc::AF_VSOCK as u32
                    && d.got == expected_got
                    && d.want == NO_FAMILY),
                "missing AF_VSOCK diff for {} call {sock_call}",
                h.kind
            );
        }
        assert!(
            diffs.iter().any(|d| d.list == "sockets"
                && d.kind == h.kind
                && d.call == h.socket
                && d.family == h.af_unix
                && d.got == ALLOWED
                && d.want == SOCKET_REFUSED),
            "missing open AF_UNIX socket diff for {}",
            h.kind
        );
        assert!(
            diffs.iter().any(|d| d.list == "sockets"
                && d.kind == h.kind
                && d.call == h.socketpair
                && d.family == h.af_unix
                && d.sock_type == libc::SOCK_DGRAM as u32
                && d.got == ALLOWED
                && d.want == SOCKET_REFUSED),
            "missing open AF_UNIX SOCK_DGRAM socketpair diff for {}",
            h.kind
        );
        // Calls with the same number on PC and Arm must have zero diffs.
        for shared in [
            h.io_uring_setup,
            h.open_tree,
            h.fsopen,
            h.fspick,
            h.open_tree_attr_or_known(),
        ] {
            assert!(
                !diffs.iter().any(|d| d.kind == h.kind && d.call == shared),
                "shared call {shared} should still match for {}",
                h.kind
            );
        }
    }

    // Positive control: the real Arm table built with `ARM_ABI` passes against both real Arm
    // kernel headers with zero diffs.
    let good_arm64 = arm_table_from_headers(&arm64_headers);
    let good_wall = wall_filter(&good_arm64);
    let good_sock = sockets_filter(&good_arm64);
    assert_eq!(good_wall.len(), 27);
    assert_eq!(good_sock.len(), 21);
    assert_table_matches_headers(&good_arm64, &both_arm);
    assert_filters_match_headers(good_wall.as_slice(), good_sock.as_slice(), &both_arm);
}

fn assert_every_number_changed_by_one_turns_red(
    base: Processor,
    base_wall: &[libc::sock_filter],
    base_sock: &[libc::sock_filter],
    headers: &[HeaderNumbers],
) {
    type Mutator = (&'static str, fn(&mut Processor, i32));
    let mutators: Vec<Mutator> = vec![
        ("native.arch", |p, d| {
            p.native.arch = p.native.arch.wrapping_add_signed(d)
        }),
        ("native.socket", |p, d| {
            p.native.socket = p.native.socket.wrapping_add_signed(d)
        }),
        ("native.socketpair", |p, d| {
            p.native.socketpair = p.native.socketpair.wrapping_add_signed(d)
        }),
        ("native.add_key", |p, d| {
            p.native.add_key = p.native.add_key.wrapping_add_signed(d)
        }),
        ("native.request_key", |p, d| {
            p.native.request_key = p.native.request_key.wrapping_add_signed(d)
        }),
        ("native.keyctl", |p, d| {
            p.native.keyctl = p.native.keyctl.wrapping_add_signed(d)
        }),
        ("compat.arch", |p, d| {
            p.compat.arch = p.compat.arch.wrapping_add_signed(d)
        }),
        ("compat.socket", |p, d| {
            p.compat.socket = p.compat.socket.wrapping_add_signed(d)
        }),
        ("compat.socketpair", |p, d| {
            p.compat.socketpair = p.compat.socketpair.wrapping_add_signed(d)
        }),
        ("compat.add_key", |p, d| {
            p.compat.add_key = p.compat.add_key.wrapping_add_signed(d)
        }),
        ("compat.request_key", |p, d| {
            p.compat.request_key = p.compat.request_key.wrapping_add_signed(d)
        }),
        ("compat.keyctl", |p, d| {
            p.compat.keyctl = p.compat.keyctl.wrapping_add_signed(d)
        }),
        ("new_mounts[0] (open_tree)", |p, d| {
            p.new_mounts[0] = p.new_mounts[0].wrapping_add_signed(d)
        }),
        ("new_mounts[1] (fsopen)", |p, d| {
            p.new_mounts[1] = p.new_mounts[1].wrapping_add_signed(d)
        }),
        ("new_mounts[2] (fspick)", |p, d| {
            p.new_mounts[2] = p.new_mounts[2].wrapping_add_signed(d)
        }),
        ("new_mounts[3] (open_tree_attr)", |p, d| {
            p.new_mounts[3] = p.new_mounts[3].wrapping_add_signed(d)
        }),
        ("new_ring (io_uring_setup)", |p, d| {
            p.new_ring = p.new_ring.wrapping_add_signed(d)
        }),
    ];

    let check_mutation = |label: &str, mutated: Processor| {
        assert!(
            !check_table_matches_headers(&mutated, headers).is_empty(),
            "{label}: table check did not catch mutation"
        );
        // Either `wall_filter` itself rejects a broken key range (middle of range!), or the
        // generated filters fail the 0..=5000 check against kernel headers.
        let built = std::panic::catch_unwind(|| (wall_filter(&mutated), sockets_filter(&mutated)));
        if let Ok((w, s)) = built {
            assert!(
                !check_filters_against_headers(w.as_slice(), s.as_slice(), headers).is_empty(),
                "{label}: filter check did not catch mutation"
            );
        }
    };

    for (name, mutate) in mutators {
        for delta in [-1, 1] {
            let mut mutated = base;
            mutate(&mut mutated, delta);
            check_mutation(&format!("{name} {delta:+}"), mutated);
        }
    }
    if let Some(bit) = base.native.mask_bit {
        for delta in [-1, 1] {
            let mut mutated = base;
            mutated.native.mask_bit = Some(bit.wrapping_add_signed(delta));
            check_mutation(&format!("native.mask_bit {delta:+}"), mutated);
        }
    }
    if let Some(sc) = base.compat.socketcall {
        for delta in [-1, 1] {
            let mut mutated = base;
            mutated.compat.socketcall = Some(sc.wrapping_add_signed(delta));
            check_mutation(&format!("compat.socketcall {delta:+}"), mutated);
        }
    }

    // Also test a hole right in the middle of the key range (`request_key` allowed while `add_key`
    // and `keyctl` stay refused): the 0..=5000 verdict check must catch it.
    for h in headers {
        let bit = h.mask_bit.unwrap_or(0);
        let mut patched = vec![
            libc::sock_filter {
                code: 0x0020,
                jt: 0,
                jf: 0,
                k: 4,
            },
            libc::sock_filter {
                code: 0x0015,
                jt: 0,
                jf: 3,
                k: h.arch,
            },
            libc::sock_filter {
                code: 0x0020,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x0015,
                jt: 0,
                jf: 1,
                k: h.request_key | bit,
            },
            libc::sock_filter {
                code: 0x0006,
                jt: 0,
                jf: 0,
                k: ALLOWED,
            },
        ];
        patched.extend_from_slice(base_wall);
        assert!(
            !check_filters_against_headers(&patched, base_sock, headers).is_empty(),
            "allowing request_key ({}) in the middle of the key range was not caught for {}",
            h.request_key,
            h.kind
        );
    }
}

#[test]
fn headers_and_filters_match_kernel_tables() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (host_headers, arm64_headers, arm32_headers) = read_all_headers(dir.path());

    assert_table_matches_headers(&CURRENT, &host_headers);
    assert_filters_match_headers(&WALL_FILTER, &SOCKETS_FILTER, &host_headers);
    assert_every_number_changed_by_one_turns_red(
        CURRENT,
        &WALL_FILTER,
        &SOCKETS_FILTER,
        &host_headers,
    );

    // Verify Arm64 + 32-bit Arm (`ARM_ABI`) against real kernel headers on PC too so a wrong
    // 32-bit Arm number turns red without needing an Arm machine.
    #[cfg(target_arch = "x86_64")]
    {
        let both_arm = [arm64_headers.clone(), arm32_headers];
        let arm_table = arm_table_from_headers(&arm64_headers);
        let arm_wall = wall_filter(&arm_table);
        let arm_sock = sockets_filter(&arm_table);
        assert_table_matches_headers(&arm_table, &both_arm);
        assert_filters_match_headers(arm_wall.as_slice(), arm_sock.as_slice(), &both_arm);
        assert_every_number_changed_by_one_turns_red(
            arm_table,
            arm_wall.as_slice(),
            arm_sock.as_slice(),
            &both_arm,
        );
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = arm32_headers;

    // Check `tests/eight_hours/attempts.py` uses the exact kernel header `keyctl` numbers.
    let attempts_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/eight_hours/attempts.py");
    let attempts_src = fs::read_to_string(&attempts_path).unwrap();
    #[cfg(target_arch = "x86_64")]
    {
        let x86 = host_headers.iter().find(|h| h.kind == "x86_64").unwrap();
        assert!(
            attempts_src.contains(&format!("\"x86_64\": {}", x86.keyctl)),
            "attempts.py missing x86_64 keyctl {}",
            x86.keyctl
        );
    }
    assert!(
        attempts_src.contains(&format!("\"aarch64\": {}", arm64_headers.keyctl)),
        "attempts.py missing aarch64 keyctl {}",
        arm64_headers.keyctl
    );
}

// ---------------------------------------------------------------------------
// Real kernel syscalls outside and under each list alone (all supported widths)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
const WAYS: [(&str, &str, &str); 4] = [
    ("plain", "cc", "-m64"),
    ("x32", "cc", "-DX32"),
    ("32-bit", "cc", "-m32"),
    ("int80", "cc", "-DINT80"),
];

#[cfg(target_arch = "aarch64")]
const WAYS: [(&str, &str, &str); 2] = [
    ("plain", "cc", ""),
    ("32-bit", "arm-linux-gnueabihf-gcc", "-marm"),
];

#[cfg(target_arch = "x86_64")]
fn on_github() -> bool {
    std::env::var_os("GITHUB_ACTIONS").is_some()
}

fn build_keys_probe(dir: &Path, (name, compiler, option): (&str, &str, &str)) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/doorway/keys.c");
    let program = dir.join(format!("keys_{name}"));
    let options = "-O1 -nostdlib -static -ffreestanding -fno-stack-protector -o";
    let mut cc = if compiler == "cc" {
        Command::new("cc")
    } else {
        Command::new(compiler)
    };
    if !option.is_empty() {
        cc.arg(option);
    }
    cc.args(options.split(' ')).args([&program, &source]);
    match cc.output() {
        Ok(out) if out.status.success() => program,
        Ok(out) => panic!(
            "{name} ({compiler}): {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => panic!("missing or unusable compiler `{compiler}` for {name}: {e}"),
    }
}

#[derive(Clone, Copy)]
enum SeccompList {
    Wall,
    Sockets,
}

fn install_seccomp(which: SeccompList) -> io::Result<()> {
    let mut wall = WALL_FILTER;
    let mut sockets = SOCKETS_FILTER;
    let (len, filter) = match which {
        SeccompList::Wall => (wall.len() as u16, wall.as_mut_ptr()),
        SeccompList::Sockets => (sockets.len() as u16, sockets.as_mut_ptr()),
    };
    let prog = libc::sock_fprog { len, filter };
    // SAFETY: plain integer prctl followed by seccomp filter copy from stack array.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn kernel_version_at_least(major: u32, minor: u32) -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release.trim().split('.');
    let maj: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min: u32 = parts
        .next()
        .and_then(|s| {
            s.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|d| d.parse().ok())
        })
        .unwrap_or(0);
    (maj, min) >= (major, minor)
}

fn rings_allowed() -> bool {
    fs::read_to_string("/proc/sys/kernel/io_uring_disabled").map_or(true, |s| s.trim() == "0")
}

/// Real kernel probe for keys, `open_tree`, `open_tree_attr`, `io_uring_setup`, sockets,
/// socket pairs, and their allowed neighbours (runs outside, under `WALL_FILTER`, and under
/// `SOCKETS_FILTER`), plus `SOCKETS_FILTER` across every supported call width via `keys.c`.
#[test]
fn really_called_on_this_kernel_outside_and_under_each_list() {
    let cur = CURRENT;
    let has_6_15 = kernel_version_at_least(6, 15);
    let ring_ok = rings_allowed();
    if !has_6_15 {
        println!("note: running kernel is < 6.15, so open_tree_attr (467) returns ENOSYS outside");
    }
    if !ring_ok {
        println!(
            "note: kernel.io_uring_disabled != 0, so io_uring_setup (425) returns EPERM outside"
        );
    }

    let key_name = format!("sandyard-calls-test-{}", std::process::id());
    let script = format!(
        r#"
import ctypes, errno, os, socket, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def call_res(nr, *args):
    ctypes.set_errno(0)
    r = libc.syscall(nr, *args)
    if r < 0:
        e = ctypes.get_errno()
        return errno.errorcode.get(e, f"ERR{{e}}")
    return f"ok:{{r}}"

# 1. Keys: create a session keyring for this child process alone, then add_key, request_key, keyctl.
KEY_SPEC_PROCESS_KEYRING = -2
KEYCTL_GET_KEYRING_ID = 0
KEYCTL_READ = 11
KEYCTL_UNLINK = 9
name = {key_name:?}.encode()
ring_r = call_res({keyctl}, KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 1, 0, 0)
if ring_r.startswith("ok:"):
    ring_id = int(ring_r.split(":")[1])
    add_r = call_res({add_key}, b"user", name, b"planted", 7, ring_id)
    req_r = call_res({request_key}, b"user", name, ctypes.c_void_p(0), 0)
    if add_r.startswith("ok:"):
        kid = int(add_r.split(":")[1])
        buf = ctypes.create_string_buffer(16)
        read_r = call_res({keyctl}, KEYCTL_READ, kid, buf, 16, 0)
        call_res({keyctl}, KEYCTL_UNLINK, kid, ring_id, 0, 0)
        read_r = "ok" if read_r == "ok:7" and buf.raw[:7] == b"planted" else f"bad:{{read_r}}"
    else:
        read_r = add_r
    print("add_key", "ok" if add_r.startswith("ok:") else add_r)
    print("request_key", "ok" if req_r.startswith("ok:") else req_r)
    print("keyctl", read_r)
else:
    print("add_key", call_res({add_key}, b"user", name, b"planted", 7, KEY_SPEC_PROCESS_KEYRING))
    print("request_key", call_res({request_key}, b"user", name, ctypes.c_void_p(0), 0))
    print("keyctl", ring_r)

# 2. Mount calls that need no user namespace: open_tree (428) and open_tree_attr (467).
AT_FDCWD = -100
r_ot = call_res({open_tree}, AT_FDCWD, b".", 0)
if r_ot.startswith("ok:"):
    os.close(int(r_ot.split(":")[1]))
    r_ot = "ok"
print("open_tree", r_ot)

r_ota = call_res({open_tree_attr}, AT_FDCWD, b".", 0, ctypes.c_void_p(0), ctypes.c_size_t(0))
if r_ota.startswith("ok:"):
    os.close(int(r_ota.split(":")[1]))
    r_ota = "ok"
print("open_tree_attr", r_ota)

# 3. io_uring_setup (425).
params = ctypes.create_string_buffer(120)
r_ring = call_res({ring}, 1, params)
if r_ring.startswith("ok:"):
    os.close(int(r_ring.split(":")[1]))
    r_ring = "ok"
print("io_uring_setup", r_ring)

# 4. Sockets and socket pairs.
def try_sock(fam, ty):
    r = call_res({socket}, fam, ty, 0)
    if r.startswith("ok:"):
        os.close(int(r.split(":")[1]))
        return "ok"
    return r

def try_pair(fam, ty):
    sv = (ctypes.c_int * 2)(-1, -1)
    r = call_res({socketpair}, fam, ty, 0, sv)
    if r.startswith("ok:"):
        os.close(sv[0])
        os.close(sv[1])
        return "ok"
    return r

print("sock_unix_stream", try_sock(socket.AF_UNIX, socket.SOCK_STREAM))
print("sock_inet_stream", try_sock(socket.AF_INET, socket.SOCK_STREAM))
print("sock_inet6_stream", try_sock(socket.AF_INET6, socket.SOCK_STREAM))
print("sock_vsock", try_sock(40, socket.SOCK_STREAM))
print("sock_alg", try_sock(38, socket.SOCK_SEQPACKET))
print("sock_netlink", try_sock(16, socket.SOCK_RAW))
print("pair_unix_stream", try_pair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC))
print("pair_unix_seqpacket", try_pair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK))
print("pair_unix_dgram", try_pair(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC))
print("pair_unix_raw", try_pair(socket.AF_UNIX, socket.SOCK_RAW))
print("pair_vsock", try_pair(40, socket.SOCK_STREAM))

# 5. Allowed neighbours (same error outside and under both filters, never blocked by seccomp).
print("n_424", call_res(424, -1, 0, ctypes.c_void_p(0), 0))
print("n_426", call_res(426, -1, 0, 0, 0, ctypes.c_void_p(0), 0))
print("n_427", call_res(427, -1, 0, ctypes.c_void_p(0), 0))
print("n_429", call_res(429, -1, b"", -1, b"", 0xffff))
print("n_431", call_res(431, -1, 0, ctypes.c_void_p(0), ctypes.c_void_p(0), 0))
print("n_432", call_res(432, -1, 0, 0))
print("n_434", call_res(434, 0, 0xffff))
{arch_neighbours}
"#,
        keyctl = cur.native.keyctl,
        add_key = cur.native.add_key,
        request_key = cur.native.request_key,
        open_tree = cur.new_mounts[0],
        open_tree_attr = cur.new_mounts[3],
        ring = cur.new_ring,
        socket = cur.native.socket,
        socketpair = cur.native.socketpair,
        arch_neighbours = if cfg!(target_arch = "x86_64") {
            r#"
print("n_key_lo", call_res(247, 99, 0, ctypes.c_void_p(0), 0, ctypes.c_void_p(0)))
print("n_key_hi", call_res(251, 99, 0, 0))
print("n_sock_lo", call_res(40, -1, -1, ctypes.c_void_p(0), 0))
print("n_sock_hi", call_res(42, -1, ctypes.c_void_p(0), 0))
print("n_pair_lo", call_res(52, -1, ctypes.c_void_p(0), ctypes.c_void_p(0)))
print("n_pair_hi", call_res(54, -1, 0, 0, ctypes.c_void_p(0), 0))
"#
        } else {
            r#"
print("n_key_lo", call_res(216, 0, 0, 0, 0, 0))
print("n_key_hi", call_res(220, 0x00020200, 0, 0, 0, 0))
print("n_sock_lo", call_res(197, -1, 0, ctypes.c_void_p(0)))
print("n_sock_hi", call_res(200, -1, ctypes.c_void_p(0), 0))
"#
        },
    );

    let run = |filter: Option<SeccompList>| -> BTreeMap<String, String> {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.args(["-I", "-c", &script]);
        if let Some(which) = filter {
            // SAFETY: installs seccomp with two async-signal-safe prctl syscalls on stack data.
            unsafe {
                cmd.pre_exec(move || install_seccomp(which));
            }
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "probe failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap();
                (k.to_owned(), v.to_owned())
            })
            .collect()
    };

    let outside = run(None);
    let wall = run(Some(SeccompList::Wall));
    let sock = run(Some(SeccompList::Sockets));

    // Positive controls outside any list.
    assert_eq!(outside["add_key"], "ok");
    assert_eq!(outside["request_key"], "ok");
    assert_eq!(outside["keyctl"], "ok");
    assert_eq!(outside["open_tree"], "ok");
    if has_6_15 {
        assert_eq!(outside["open_tree_attr"], "ok");
    } else {
        assert!(
            matches!(outside["open_tree_attr"].as_str(), "ok" | "ENOSYS"),
            "unexpected outside open_tree_attr: {}",
            outside["open_tree_attr"]
        );
    }
    if ring_ok {
        assert_eq!(outside["io_uring_setup"], "ok");
    } else {
        assert_eq!(outside["io_uring_setup"], "EPERM");
    }
    for k in [
        "sock_unix_stream",
        "sock_inet_stream",
        "sock_inet6_stream",
        "sock_vsock",
        "sock_alg",
        "sock_netlink",
        "pair_unix_stream",
        "pair_unix_seqpacket",
        "pair_unix_dgram",
        "pair_unix_raw",
    ] {
        assert_eq!(outside[k], "ok", "outside control {k}");
    }
    // On Linux ENOTSUP and EOPNOTSUPP share errno 95; Python may name either.
    assert!(
        matches!(outside["pair_vsock"].as_str(), "EOPNOTSUPP" | "ENOTSUP"),
        "unexpected outside pair_vsock: {}",
        outside["pair_vsock"]
    );

    // Under WALL_FILTER alone: keys/ring -> ENOSYS, mounts -> EPERM, forbidden sockets -> EAFNOSUPPORT.
    assert_eq!(wall["add_key"], "ENOSYS");
    assert_eq!(wall["request_key"], "ENOSYS");
    assert_eq!(wall["keyctl"], "ENOSYS");
    assert_eq!(wall["open_tree"], "EPERM");
    assert_eq!(wall["open_tree_attr"], "EPERM");
    assert_eq!(wall["io_uring_setup"], "ENOSYS");
    for k in [
        "sock_unix_stream",
        "sock_inet_stream",
        "sock_inet6_stream",
        "pair_unix_stream",
        "pair_unix_seqpacket",
        "pair_unix_dgram",
        "pair_unix_raw",
    ] {
        assert_eq!(wall[k], "ok", "wall allowed {k}");
    }
    for k in ["sock_vsock", "sock_alg", "sock_netlink", "pair_vsock"] {
        assert_eq!(wall[k], "EAFNOSUPPORT", "wall refused {k}");
    }

    // Under SOCKETS_FILTER alone: unconnected AF_UNIX sockets and DGRAM/RAW pairs -> EACCES.
    assert_eq!(sock["sock_unix_stream"], "EACCES");
    assert_eq!(sock["pair_unix_dgram"], "EACCES");
    assert_eq!(sock["pair_unix_raw"], "EACCES");
    for k in [
        "sock_inet_stream",
        "sock_inet6_stream",
        "pair_unix_stream",
        "pair_unix_seqpacket",
        "add_key",
        "request_key",
        "keyctl",
        "open_tree",
    ] {
        assert_eq!(sock[k], "ok", "sockets filter allowed {k}");
    }

    // Every allowed neighbour gives the exact same non-seccomp result outside and under both lists.
    for (k, v) in &outside {
        if k.starts_with("n_") {
            assert_ne!(v, "ENOSYS", "neighbour {k} not implemented on kernel");
            assert_eq!(wall[k], *v, "wall altered neighbour {k}");
            assert_eq!(sock[k], *v, "sockets filter altered neighbour {k}");
        }
    }

    // Also run `keys.c` under `SOCKETS_FILTER` alone in every supported call width (`plain`,
    // `x32`, `32-bit`, `int80` on x86-64; `plain`, `32-bit` on aarch64).
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let ring = if ring_ok { 0 } else { -1 };
    let mut widths_tested = 0usize;
    for way in WAYS {
        let name = way.0;
        let program = build_keys_probe(dir.path(), way);
        let extra = match name {
            "plain" | "x32" => Some("upper half"),
            _ if cfg!(target_arch = "x86_64") => Some("socketcall"),
            _ => None,
        };
        let mut x32_noted = false;
        let mut hit_enoexec = false;
        for (family, kind, pair_allowed) in [
            (libc::AF_UNIX, libc::SOCK_STREAM, true),
            (libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, true),
            (
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK,
                true,
            ),
            (libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, false),
            (libc::AF_UNIX, libc::SOCK_RAW, false),
            (libc::AF_INET, libc::SOCK_STREAM, true),
        ] {
            let mut command = Command::new(&program);
            command.args([family, kind].map(|n| n.to_string()));
            let control = match command.output() {
                Ok(out) => {
                    assert!(out.status.success(), "{name} outside failed: {out:?}");
                    String::from_utf8(out.stdout).unwrap()
                }
                Err(e) if name == "32-bit" && e.raw_os_error() == Some(libc::ENOEXEC) => {
                    println!("NOT TESTED: 32-bit ({name}): kernel returned ENOEXEC");
                    #[cfg(target_arch = "x86_64")]
                    assert!(!on_github());
                    hit_enoexec = true;
                    break;
                }
                Err(e) => panic!("{name}: {e}"),
            };
            let unknown = match extra {
                Some(label) => format!("socket -38\npair -38\n{label} -38\nring -38\n"),
                None => "socket -38\npair -38\nring -38\n".to_owned(),
            };
            let x32_absent = name == "x32" && control == unknown;
            if x32_absent && !x32_noted {
                println!("NOT TESTED: x32 positive control: kernel returned ENOSYS");
                x32_noted = true;
            }
            if !x32_absent {
                let pair = if family == libc::AF_UNIX { 0 } else { -95 };
                let expected_control = match extra {
                    Some(label) => format!("socket 0\npair {pair}\n{label} 0\nring {ring}\n"),
                    None => format!("socket 0\npair {pair}\nring {ring}\n"),
                };
                assert_eq!(
                    control, expected_control,
                    "sockets outside control ({name}, family {family}, kind {kind})"
                );
            }

            // SAFETY: installs SOCKETS_FILTER with two async-signal-safe prctl syscalls.
            unsafe {
                command.pre_exec(|| install_seccomp(SeccompList::Sockets));
            }
            let out = command.output().unwrap();
            assert!(out.status.success(), "{name} under SOCKETS_FILTER: {out:?}");
            let said = String::from_utf8(out.stdout).unwrap();

            let want_sock = if family == libc::AF_UNIX {
                -13
            } else if x32_absent {
                -38
            } else {
                0
            };
            let want_pair = if family == libc::AF_UNIX {
                if !pair_allowed {
                    -13
                } else if x32_absent {
                    -38
                } else {
                    0
                }
            } else if x32_absent {
                -38
            } else {
                -95
            };
            let want_ring = if x32_absent { -38 } else { ring };
            let expected_filtered = match extra {
                Some("socketcall") => format!(
                    "socket {want_sock}\npair {want_pair}\nsocketcall -13\nring {want_ring}\n"
                ),
                Some("upper half") => format!(
                    "socket {want_sock}\npair {want_pair}\nupper half {want_sock}\nring {want_ring}\n"
                ),
                Some(other) => panic!("unexpected extra label {other}"),
                None => format!("socket {want_sock}\npair {want_pair}\nring {want_ring}\n"),
            };
            assert_eq!(
                said, expected_filtered,
                "SOCKETS_FILTER ({name}, family {family}, kind {kind})"
            );
        }
        if hit_enoexec {
            break;
        }
        widths_tested += 1;
    }
    #[cfg(target_arch = "x86_64")]
    assert!(widths_tested == WAYS.len() || !on_github());
    #[cfg(target_arch = "aarch64")]
    assert!(widths_tested >= 1);
}

/// Tests all four mount calls (`open_tree`, `fsopen`, `fspick`, `open_tree_attr`) and their
/// neighbours in a user+mount namespace across every supported call width (`plain`, `x32`,
/// `32-bit`, `int80` on x86-64; `plain`, `32-bit` on aarch64), proving they succeed outside the
/// wall list and return `EPERM` under `WALL_FILTER`.
#[test]
fn mount_calls_in_user_namespace_work_outside_and_fail_under_the_wall_list() {
    let cur = CURRENT;
    let has_6_15 = kernel_version_at_least(6, 15);
    // Serialize WALL_FILTER as raw bytes to load inside the user+mount namespace child.
    let filter_hex: String = WALL_FILTER
        .iter()
        .flat_map(|f| {
            let mut b = [0u8; 8];
            b[0..2].copy_from_slice(&f.code.to_ne_bytes());
            b[2] = f.jt;
            b[3] = f.jf;
            b[4..8].copy_from_slice(&f.k.to_ne_bytes());
            b
        })
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let run_python_in_userns = |script: &str, args: &[&str]| -> String {
        let mut direct_cmd = Command::new("unshare");
        direct_cmd
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "/usr/bin/python3",
                "-I",
                "-c",
                script,
            ])
            .args(args);
        let direct = direct_cmd.output().unwrap();
        let out = if direct.status.success() {
            direct
        } else {
            let mut bwrap_cmd = Command::new("/usr/bin/bwrap");
            bwrap_cmd
                .args([
                    "--unshare-user",
                    "--uid",
                    "0",
                    "--gid",
                    "0",
                    "--cap-add",
                    "ALL",
                    "--die-with-parent",
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    script,
                ])
                .args(args);
            bwrap_cmd.output().unwrap()
        };
        assert!(
            out.status.success(),
            "userns probe ({args:?}) failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // 1. Native Python probe in user+mount namespace (with neighbours 429, 431, 432, 434).
    let py_script = format!(
        r#"
import ctypes, errno, os, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def call_res(nr, *args):
    ctypes.set_errno(0)
    r = libc.syscall(nr, *args)
    if r < 0:
        e = ctypes.get_errno()
        return errno.errorcode.get(e, f"ERR{{e}}")
    return f"ok:{{r}}"

if sys.argv[1] == "wall":
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    raw = bytes.fromhex({filter_hex:?})
    buf = ctypes.create_string_buffer(raw, len(raw))
    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    prog = SockFprog(len(raw) // 8, ctypes.addressof(buf))
    assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    assert libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) == 0

AT_FDCWD = -100
OPEN_TREE_CLONE = 1
AT_RECURSIVE = 0x8000
for name, res in [
    ("open_tree", call_res({open_tree}, AT_FDCWD, b"/", OPEN_TREE_CLONE | AT_RECURSIVE)),
    ("fsopen", call_res({fsopen}, b"tmpfs", 0)),
    ("fspick", call_res({fspick}, AT_FDCWD, b"/", 0)),
    ("open_tree_attr", call_res({open_tree_attr}, AT_FDCWD, b"/", OPEN_TREE_CLONE | AT_RECURSIVE, ctypes.c_void_p(0), ctypes.c_size_t(0))),
]:
    if res.startswith("ok:"):
        os.close(int(res.split(":")[1]))
        res = "ok"
    print(name, res)

print("n_429", call_res(429, -1, b"", -1, b"", 0xffff))
print("n_431", call_res(431, -1, 0, ctypes.c_void_p(0), ctypes.c_void_p(0), 0))
print("n_432", call_res(432, -1, 0, 0))
print("n_434", call_res(434, 0, 0xffff))
"#,
        open_tree = cur.new_mounts[0],
        fsopen = cur.new_mounts[1],
        fspick = cur.new_mounts[2],
        open_tree_attr = cur.new_mounts[3],
    );

    let parse_map = |text: &str| -> BTreeMap<String, String> {
        text.lines()
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap();
                (k.to_owned(), v.to_owned())
            })
            .collect()
    };

    let outside = parse_map(&run_python_in_userns(&py_script, &["control"]));
    let wall = parse_map(&run_python_in_userns(&py_script, &["wall"]));

    assert_eq!(
        outside["open_tree"], "ok",
        "outside open_tree(OPEN_TREE_CLONE) failed (on Ubuntu without bwrap.sh, unpriv_bwrap denies userns capabilities): {outside:?}"
    );
    assert_eq!(outside["fsopen"], "ok");
    assert_eq!(outside["fspick"], "ok");
    if has_6_15 {
        assert_eq!(outside["open_tree_attr"], "ok");
    } else {
        assert!(
            matches!(outside["open_tree_attr"].as_str(), "ok" | "ENOSYS"),
            "unexpected outside open_tree_attr: {}",
            outside["open_tree_attr"]
        );
    }

    assert_eq!(wall["open_tree"], "EPERM");
    assert_eq!(wall["fsopen"], "EPERM");
    assert_eq!(wall["fspick"], "EPERM");
    assert_eq!(wall["open_tree_attr"], "EPERM");

    for k in ["n_429", "n_431", "n_432", "n_434"] {
        assert_ne!(outside[k], "EPERM", "neighbour {k}");
        assert_eq!(wall[k], outside[k], "wall altered neighbour {k}");
    }

    // 2. Compiled `keys.c` mount probes in every supported call width (`plain`, `x32`, `32-bit`,
    // `int80` on x86-64; `plain`, `32-bit` on aarch64) inside the user+mount namespace.
    let exec_wrapper = format!(
        r#"
import ctypes, errno, os, sys

mode, probe = sys.argv[1], sys.argv[2]
if mode == "wall":
    libc = ctypes.CDLL(None, use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    raw = bytes.fromhex({filter_hex:?})
    buf = ctypes.create_string_buffer(raw, len(raw))
    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    prog = SockFprog(len(raw) // 8, ctypes.addressof(buf))
    assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    assert libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) == 0
try:
    os.execv(probe, [probe, "userns"])
except OSError as e:
    if e.errno == errno.ENOEXEC:
        print("ENOEXEC")
        sys.exit(0)
    raise
"#
    );

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut widths_tested = 0usize;
    for way in WAYS {
        let name = way.0;
        let probe = build_keys_probe(dir.path(), way);
        let probe_str = probe.to_str().unwrap();
        let out_raw = run_python_in_userns(&exec_wrapper, &["control", probe_str]);
        if out_raw.trim() == "ENOEXEC" {
            assert_eq!(name, "32-bit", "unexpected ENOEXEC for {name}");
            println!("NOT TESTED: 32-bit ({name}): kernel returned ENOEXEC");
            #[cfg(target_arch = "x86_64")]
            assert!(!on_github());
            break;
        }
        let wall_raw = run_python_in_userns(&exec_wrapper, &["wall", probe_str]);
        let out_map = parse_map(&out_raw);
        let wall_map = parse_map(&wall_raw);

        let x32_absent = name == "x32" && out_map.values().all(|v| v == "-38");
        if x32_absent {
            println!("NOT TESTED: x32 mount positive control: kernel returned ENOSYS");
        } else {
            assert_eq!(out_map["open_tree"], "0", "{name} outside open_tree");
            assert_eq!(out_map["fsopen"], "0", "{name} outside fsopen");
            assert_eq!(out_map["fspick"], "0", "{name} outside fspick");
            if has_6_15 {
                assert_eq!(
                    out_map["open_tree_attr"], "0",
                    "{name} outside open_tree_attr"
                );
            } else {
                assert!(
                    matches!(out_map["open_tree_attr"].as_str(), "0" | "-38"),
                    "{name} outside open_tree_attr: {}",
                    out_map["open_tree_attr"]
                );
            }
        }

        // Under `WALL_FILTER`, all four mount calls must return `-1` (`-EPERM`) in every width
        // (even on x32 without x32 kernel support and on kernels < 6.15).
        for m in ["open_tree", "fsopen", "fspick", "open_tree_attr"] {
            assert_eq!(wall_map[m], "-1", "{name} wall {m}");
        }
        for n in ["n_429", "n_432", "n_434"] {
            assert_ne!(out_map[n], "-1", "{name} outside neighbour {n}");
            assert_eq!(wall_map[n], out_map[n], "{name} wall altered neighbour {n}");
        }
        widths_tested += 1;
    }
    #[cfg(target_arch = "x86_64")]
    assert!(widths_tested == WAYS.len() || !on_github());
    #[cfg(target_arch = "aarch64")]
    assert!(widths_tested >= 1);
}

#[test]
fn unknown_processor_does_not_compile() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let calls_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/calls.rs");
    let src = fs::read_to_string(&calls_rs).unwrap();
    let guard_msg = "Sandyard has no table of system call numbers for this processor";
    assert!(
        src.contains(&format!("compile_error!(\"{guard_msg}\")")),
        "src/calls.rs must refuse unknown processors at compile time"
    );
    assert!(
        src.contains("target_pointer_width = \"64\""),
        "src/calls.rs must require 64-bit pointers so x32 builds cannot get open lists"
    );
    assert!(
        src.contains("target_endian = \"little\""),
        "src/calls.rs must require little-endian Arm64"
    );

    let compile_snippet = |filename: &str, content: &str| -> (bool, String) {
        let path = dir.path().join(filename);
        fs::write(&path, content).unwrap();
        let out = Command::new("rustc")
            .args(["--crate-type=lib", "--edition=2024", "--out-dir"])
            .arg(dir.path())
            .arg(&path)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // Positive control: the unmodified copy on this supported processor does NOT hit
    // `compile_error!`; it only stops later because `libc` is not linked into this standalone run.
    let (_ok, control_err) = compile_snippet("control_calls.rs", &src);
    assert!(
        !control_err.contains(guard_msg),
        "unmodified src/calls.rs unexpectedly hit compile_error! on this processor:\n{control_err}"
    );
    assert!(
        control_err.contains("libc"),
        "expected unmodified copy to proceed past cfg guard until missing libc:\n{control_err}"
    );

    // 1. Unknown processor architecture.
    let unknown_arch = src
        .replace(
            "target_arch = \"x86_64\"",
            "target_arch = \"sandyard_unknown_a\"",
        )
        .replace(
            "target_arch = \"aarch64\"",
            "target_arch = \"sandyard_unknown_b\"",
        );
    assert_ne!(unknown_arch, src);
    let (ok, stderr) = compile_snippet("unknown_arch.rs", &unknown_arch);
    assert!(!ok, "unknown processor compiled unexpectedly");
    assert!(
        stderr.contains(guard_msg),
        "expected compile_error! for unknown arch, got:\n{stderr}"
    );

    // 2. Non-64-bit pointer width on a known architecture (such as x32 on x86-64).
    let wrong_width = src.replace(
        "target_pointer_width = \"64\"",
        "target_pointer_width = \"32\"",
    );
    assert_ne!(wrong_width, src);
    let (ok, stderr) = compile_snippet("wrong_pointer_width.rs", &wrong_width);
    assert!(!ok, "32-bit pointer width compiled unexpectedly");
    assert!(
        stderr.contains(guard_msg),
        "expected compile_error! for x32 / non-64-bit pointer width, got:\n{stderr}"
    );
}
