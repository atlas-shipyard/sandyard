//! Pinned `pixi` binary verification and yard environment constants.
//!
//! Sandyard never downloads `pixi`. Every check and start opens `pixi` once, checks permissions,
//! file type, and SHA-256 checksum through that descriptor (accepting hard links, like `nono`),
//! and mounts `/run/pixi/pixi` read-only from that descriptor.

use std::env;
use std::path::{Path, PathBuf};

use crate::doorway::programs_dir;
use crate::nono::{first_existing, verify_pinned_binary};
use crate::types::{CheckedFile, Refusal, RefusalKind, SandyardResult};

pub const PIXI_REQUIRED_VERSION: &str = "0.87.0";
/// The checksum of the static musl `pixi` binary, not of the `.tar.gz` archive.
pub const PIXI_BINARY_SHA256: &str =
    "51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723";
pub const PIXI_PROGRAM_LIMIT_BYTES: u64 = 128 * 1024 * 1024;

pub const INSIDE_PIXI_DIR: &str = "/run/pixi";
pub const INSIDE_PIXI_PATH: &str = "/run/pixi/pixi";
pub const INSIDE_PIXI_HOME: &str = "/home/yard/env";
pub const INSIDE_PIXI_CACHE_DIR: &str = "/home/yard/env/cache";
pub const INSIDE_PIXI_BIN: &str = "/home/yard/env/bin";
pub const CONDA_SERVER: &str = "conda.anaconda.org";

/// Finds `pixi` and checks it. The launcher and the service must find the same file, and the
/// service knows nothing of the owner's `PATH`. So only these places count: beside `sandyard`,
/// beside Sandyard's other programs, and `/usr/bin/pixi`.
pub fn locate_and_verify_pixi() -> SandyardResult<CheckedFile> {
    let mut places = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        places.push(dir.join("pixi"));
    }
    places.push(programs_dir()?.join("pixi"));
    places.push("/usr/bin/pixi".into());
    let mut unique = Vec::with_capacity(places.len());
    for path in places {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    locate_verified_pixi(&unique)
}

/// The first place that has a file counts, right or wrong.
pub fn locate_verified_pixi(places: &[PathBuf]) -> SandyardResult<CheckedFile> {
    if let Some(path) = first_existing(places) {
        return verify_pixi_binary(path);
    }
    let names: Vec<_> = places
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    Err(wrong(format!(
        "pixi is not installed. It must be one of these files: {}.",
        names.join(", ")
    )))
}

/// Opens `path` once, checks permissions, file type, and checksum through that descriptor
/// (accepting hard links, like `nono`), and returns the handle so the mount comes from the same
/// descriptor.
pub fn verify_pixi_binary(path: &Path) -> SandyardResult<CheckedFile> {
    verify_pinned_binary(path, PIXI_BINARY_SHA256, PIXI_PROGRAM_LIMIT_BYTES).map_err(|e| {
        let reason = e.message;
        wrong(format!(
            "{path:?} is not pixi {PIXI_REQUIRED_VERSION}: {reason}."
        ))
    })
}

/// Environment variables that keep `pixi` environments and caches inside `/home/yard/env`.
pub fn pixi_environment() -> [(&'static str, &'static str); 2] {
    [
        ("PIXI_HOME", INSIDE_PIXI_HOME),
        ("PIXI_CACHE_DIR", INSIDE_PIXI_CACHE_DIR),
    ]
}

fn wrong(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::PixiVerificationFailed, reason).with_hint(format!(
        "Install Sandyard again, or get pixi-x86_64-unknown-linux-musl.tar.gz \
         (v{PIXI_REQUIRED_VERSION}) from prefix-dev/pixi on GitHub and put pixi \
         (SHA-256 {PIXI_BINARY_SHA256}) in the same folder as sandyard or in /usr/bin."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn missing_link_writable_and_tampered_pixi_are_refused() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let base = dir.path().canonicalize().unwrap();

        let missing = base.join("missing/pixi");
        let err = locate_verified_pixi(std::slice::from_ref(&missing)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("pixi is not installed."), "{err}");
        assert!(
            err.hint
                .as_deref()
                .is_some_and(|h| h.contains(PIXI_BINARY_SHA256)),
            "{err}"
        );

        let wrong = base.join("wrong-pixi");
        fs::write(&wrong, b"not pixi").unwrap();
        fs::set_permissions(&wrong, fs::Permissions::from_mode(0o755)).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&wrong)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("its checksum is"), "{err}");

        let writable = base.join("writable-pixi");
        fs::write(&writable, b"not pixi").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&writable)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("others can write to it"), "{err}");

        let link = base.join("link-pixi");
        symlink(&wrong, &link).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&link)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("link or cannot be opened"), "{err}");

        let subdir = base.join("dir-pixi");
        fs::create_dir(&subdir).unwrap();
        let err = locate_verified_pixi(&[subdir]).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("no ordinary file"), "{err}");
    }

    #[test]
    fn pixi_env_places_home_and_cache_inside_yard_env() {
        assert_eq!(
            pixi_environment(),
            [
                ("PIXI_HOME", "/home/yard/env"),
                ("PIXI_CACHE_DIR", "/home/yard/env/cache"),
            ]
        );
    }
}
