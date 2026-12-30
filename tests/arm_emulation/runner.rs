//! Small standalone Arm64 seccomp launcher compiled directly from `src/calls.rs`.
//!
//! Installs either of Sandyard's real Arm64 seccomp lists (`WALL_FILTER` or `SOCKETS_FILTER`)
//! alone without nono, or the planted F187 fault ("only the Arm processor names added, with PC
//! syscall numbers"), and then execs the given probe binary (64-bit or 32-bit Arm).

use std::env;
use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[allow(dead_code)]
#[path = "../../src/calls.rs"]
mod calls;

/// Planted fault from F187: Arm64 and 32-bit Arm architecture IDs paired with x86-64/i386 syscall
/// numbers instead of Arm numbers.
const FAULTY_ARM_WITH_PC_NUMBERS: calls::Processor = calls::Processor {
    native: calls::Abi {
        arch: calls::AARCH64,
        mask_bit: None,
        socket: 41,
        socketpair: 53,
        socketcall: None,
        add_key: 248,
        request_key: 249,
        keyctl: 250,
    },
    compat: calls::Abi {
        arch: calls::ARM,
        mask_bit: None,
        socket: 359,
        socketpair: 360,
        socketcall: None,
        add_key: 286,
        request_key: 287,
        keyctl: 288,
    },
    new_mounts: calls::NEW_MOUNTS,
    new_ring: calls::NEW_RING,
};

fn install_seccomp(lines: &[libc::sock_filter]) -> io::Result<()> {
    let mut copy = lines.to_vec();
    let prog = libc::sock_fprog {
        len: copy.len() as u16,
        filter: copy.as_mut_ptr(),
    };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `prog` points to `copy`, which holds `prog.len` valid BPF instructions and lives
    // across the call while the kernel copies them.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn filter_hex(lines: &[libc::sock_filter]) -> String {
    let mut out = String::with_capacity(lines.len() * 16);
    for l in lines {
        let mut bytes = [0u8; 8];
        bytes[0..2].copy_from_slice(&l.code.to_ne_bytes());
        bytes[2] = l.jt;
        bytes[3] = l.jf;
        bytes[4..8].copy_from_slice(&l.k.to_ne_bytes());
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let Some(mode) = args.first().and_then(|s| s.to_str()) else {
        eprintln!(
            "usage: runner info | (wall|sockets|faulty-wall|faulty-sockets) -- CMD [ARGS...]"
        );
        std::process::exit(2);
    };

    if mode == "info" {
        println!("target_arch {}", env::consts::ARCH);
        println!("native_arch {:#x}", calls::CURRENT.native.arch);
        println!("compat_arch {:#x}", calls::CURRENT.compat.arch);
        println!("wall_len {}", calls::WALL_FILTER.len());
        println!("sockets_len {}", calls::SOCKETS_FILTER.len());
        println!("wall_bpf_hex {}", filter_hex(&calls::WALL_FILTER));
        println!("sockets_bpf_hex {}", filter_hex(&calls::SOCKETS_FILTER));
        return;
    }

    if args.get(1).and_then(|s| s.to_str()) != Some("--") || args.len() < 3 {
        eprintln!("usage: runner (wall|sockets|faulty-wall|faulty-sockets) -- CMD [ARGS...]");
        std::process::exit(2);
    }

    let faulty_wall = calls::wall_filter(&FAULTY_ARM_WITH_PC_NUMBERS);
    let faulty_sockets = calls::sockets_filter(&FAULTY_ARM_WITH_PC_NUMBERS);
    let filter: &[libc::sock_filter] = match mode {
        "wall" => &calls::WALL_FILTER,
        "sockets" => &calls::SOCKETS_FILTER,
        "faulty-wall" => faulty_wall.as_slice(),
        "faulty-sockets" => faulty_sockets.as_slice(),
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    };

    if let Err(err) = install_seccomp(filter) {
        eprintln!("runner: failed to install seccomp filter ({mode}): {err}");
        std::process::exit(125);
    }

    let err = Command::new(&args[2]).args(&args[3..]).exec();
    eprintln!("runner: exec {:?} failed: {err}", &args[2]);
    std::process::exit(126);
}
