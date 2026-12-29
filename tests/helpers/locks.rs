//! Wait until a lock dropped in this process is free again.

use std::{
    fs::{self, File},
    path::Path,
    time::{Duration, Instant},
};

/// After this process closes a lock, another test thread may still hold a copy of the file
/// until its child begins. Wait until the lock can be taken again.
pub fn wait_until_lock_free(path: &Path) {
    let file = File::open(path).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match file.try_lock() {
            Ok(()) => {
                file.unlock().unwrap();
                return;
            }
            Err(fs::TryLockError::WouldBlock) => {
                assert!(Instant::now() < end, "waited in vain: the lock is free");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(fs::TryLockError::Error(e)) => panic!("lock {}: {e}", path.display()),
        }
    }
}
