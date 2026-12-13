//! Links the wall helper, and only it, without any shared library.
//!
//! On Ubuntu the helper has a permission that other programs lack, so nobody may choose code for
//! it, as the variable LD_PRELOAD does for an ordinary program. Cargo has no setting for one
//! program of a package. The main program must stay dynamic, because the system's lookup of names
//! needs shared libraries.
//!
//! Rust names the C library as `-lc -lm -lgcc_s`. The linker finds the small files below first,
//! and they lead it to the static libraries that come with every C compiler. The result is like
//! with Rust's own setting `+crt-static`: one file, which the kernel loads at a random address.
//! The test `the_helper_is_one_file_without_shared_libraries` looks at it.

use std::{env, fs, path::Path};

const HELPER: &str = "sandyard-wall";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let dir = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    for (name, libraries) in [
        ("c", "libc.a"),
        ("m", "libm.a"),
        ("gcc_s", "libgcc_eh.a libgcc.a libc.a"),
    ] {
        let file = Path::new(&dir).join(format!("lib{name}.so"));
        fs::write(file, format!("GROUP({libraries})\n")).expect("OUT_DIR is writable");
    }
    for option in [&format!("-L{dir}"), "-static-pie"] {
        println!("cargo::rustc-link-arg-bin={HELPER}={option}");
    }
}
