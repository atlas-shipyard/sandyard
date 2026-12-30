//! Entry point for the `sandyard` binary.

const fn build_commit_mark(commit: Option<&str>) -> [u8; 63] {
    let mut out = [0u8; 63];
    let prefix = b"SANDYARD_BUILD_COMMIT:";
    let mut i = 0;
    while i < prefix.len() {
        out[i] = prefix[i];
        i += 1;
    }
    if let Some(c) = commit {
        let bytes = c.as_bytes();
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

/// Full 40-digit commit marker embedded when `SANDYARD_COMMIT_FULL` is set at build time.
#[used]
static BUILD_COMMIT_MARK: [u8; 63] = build_commit_mark(option_env!("SANDYARD_COMMIT_FULL"));

fn main() {
    let code = sandyard::cli::parse_and_dispatch();
    std::process::exit(code);
}
