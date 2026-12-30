# Arm64 Emulation Suite

Boots a full emulated Ubuntu 24.04 Arm64 computer (`qemu-system-aarch64` with an AArch32-capable
CPU such as `cortex-a53`) to prove both 64-bit (`aarch64`) and 32-bit (`arm` EABI) seccomp lists
on a real Arm64 Linux kernel without needing a physical or rented 32-bit-capable Arm64 server.

## Files

- `machine.py` — Reusable Ubuntu 24.04 Arm64 emulator (`ensure_image` with HTTPS + SHA-256 and
  GPG verification when the Ubuntu cloud-image keyring is installed, CoW overlay disk, ephemeral
  SSH key in a throwaway directory, `Arm64Machine` context manager, and clean shutdown verification).
- `probe.c` — Standalone freestanding C syscall probe compiled statically for both `aarch64` and
  32-bit `arm` EABI (with compile-time `_Static_assert` checks against `<asm/unistd.h>`, including
  32-bit Arm private `cacheflush` `0xF0002`).
- `runner.rs` — Small Arm64 seccomp launcher compiled directly against `src/calls.rs` for both real
  filters (`WALL_FILTER`, `SOCKETS_FILTER`) and the planted red fault ("only the Arm processor names
  added, with PC syscall numbers").
- `guest_suite.py` — Runs inside the emulated Ubuntu 24.04 Arm64 guest: outside controls, both
  lists alone without nono, the real `sandyard-wall` helper with `bubblewrap` and Ubuntu's AppArmor
  profile, an open-list control helper (`sandyard-wall-open`) inside the same yard, and the planted
  red build.
- `judge.py` — Offline judge, `src/calls.rs` call-coverage verifier, and report renderer. Marks
  any row `"not tested"` if its required controls fail or are missing, marks yard-only mount calls
  that refuse even without our list as `"not tested in the yard, proved by the list alone"`, and
  fails if any required section, `env` field, neighbour, or cleanup record is missing.
- `run.py` — Cross-compiles on x86-64 (including fetching the signed Ubuntu 24.04 `bubblewrap:arm64`
  package on the host), boots the emulated guest, runs `guest_suite.py`, prints raw answers,
  verifies host and guest cleanup, and renders the report.
- `test_emulation.py` and `main.rs` — Fast unit tests (`cargo test --test arm_emulation`) that run
  without QEMU or network access.

## Running inside a disposable x86-64 Ubuntu 24.04 machine

Install the cross-compilers and QEMU packages once in the disposable machine:

```sh
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \
  qemu-system-arm qemu-efi-aarch64 qemu-utils cloud-image-utils \
  openssh-client ubuntu-cloudimage-keyring \
  gcc-aarch64-linux-gnu libc6-dev-arm64-cross linux-libc-dev-arm64-cross \
  gcc-arm-linux-gnueabihf libc6-dev-armhf-cross linux-libc-dev-armhf-cross
rustup target add aarch64-unknown-linux-gnu
```

Then run the full emulation proof:

```sh
python3 -B tests/arm_emulation/run.py --throwaway-machine
```

To reuse the emulated machine for other commands:

```sh
python3 -B tests/arm_emulation/machine.py image --cache-dir target/arm-emulation/images
python3 -B tests/arm_emulation/machine.py exec \
  --image target/arm-emulation/images/ubuntu-24.04-server-cloudimg-arm64.img \
  --workdir target/arm-emulation -- uname -a
```

## What emulation cannot show

Software emulation (`qemu-system-aarch64` under TCG) proves syscall filtering and kernel ABI
behaviour for 64-bit and 32-bit Arm programs, including the 32-bit half that 64-bit-only Arm64
server processors cannot run. It cannot show:

- **Time:** start times, timeouts, or throughput under software emulation.
- **Memory:** real memory budgets, cgroup pressure, or OOM behaviour in a synthetic 2 GiB guest.
- **The rented processor:** hardware-specific behaviour on a real Arm64 server (which runs 64-bit
  only and must be tested separately once emulation controls and lists pass).
- **Stacked lists or `nono`:** the starter's sockets list is tried alone here (never inside the
  yard and never stacked with the wall list), and `nono` is not present.
- **Other kernels or page sizes:** only Ubuntu 24.04 kernel `6.8` with `4 KiB` pages was tested.
- **Manual re-runs:** CI runs only the fast unit tests (`tests/arm_emulation/main.rs`), so this
  emulation must be rerun whenever `src/calls.rs`, `sandyard-wall`, or `probe.c` changes, and
  before renting an Arm64 server.
