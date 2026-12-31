//! Entry point for the `sandyard` binary.

const fn build_source_mark(source: Option<&str>) -> [u8; 63] {
    let mut out = [0u8; 63];
    let prefix = b"SANDYARD_BUILD_SOURCE:";
    let mut i = 0;
    while i < prefix.len() {
        out[i] = prefix[i];
        i += 1;
    }
    if let Some(s) = source {
        let bytes = s.as_bytes();
        if bytes.len() == 40 {
            let mut j = 0;
            while j < 40 {
                out[prefix.len() + j] = bytes[j];
                j += 1;
            }
            return out;
        }
    }
    let unknown = b"unknown";
    let mut j = 0;
    while j < unknown.len() {
        out[prefix.len() + j] = unknown[j];
        j += 1;
    }
    out
}

/// Fixed build-switch marker read directly from the binary by `packaging/release.py` and `tests/release/run.py`.
#[used]
static ARM64_SWITCH_MARK: [u8; 40] = if sandyard::check::ARM64_SUPPORTED {
    *b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\0"
} else {
    *b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\0"
};

/// The 40-digit checksum of the source, embedded when `SANDYARD_SOURCE_FULL` is set at build time.
#[used]
static BUILD_SOURCE_MARK: [u8; 63] = build_source_mark(option_env!("SANDYARD_SOURCE_FULL"));

fn main() {
    let code = sandyard::cli::parse_and_dispatch();
    std::process::exit(code);
}
