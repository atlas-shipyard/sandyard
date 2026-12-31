#!/usr/bin/env bash
set -euo pipefail

HTTP_PORT="${1:?missing HTTP_PORT}"
HOST_REPO_ROOT="${2:?missing HOST_REPO_ROOT}"
uname -a
getconf PAGESIZE
free -m
df -h /

rm -rf "$HOME/a3-arm" && mkdir -p "$HOME/a3-arm/agents" "$HOME/a3-arm/suite"
cd "$HOME/a3-arm"
t0=$(date +%s)
curl --fail -sS "http://10.0.2.2:${HTTP_PORT}/SHA256SUMS" -o SHA256SUMS
while read -r digest fname; do
    curl --fail -sS "http://10.0.2.2:${HTTP_PORT}/${fname}" -o "${fname}"
done < SHA256SUMS
sha256sum -c SHA256SUMS >/dev/null
t1=$(date +%s)
echo "transfer_and_verify_seconds=$((t1 - t0))"

mv claude codex grok omp agents/
mv agents.json inventory.json strace_parser.py mutate_in_yard.py judge.py pc_suite.py suite/
chmod 0755 agents/* sandyard sandyard-wall nono pixi test_omp test_codex suite/*.py

sudo dpkg -i "$HOME/a3-arm"/bubblewrap_*.deb
sudo dpkg -i "$HOME/a3-arm"/*.deb || true

lib=/usr/lib/sandyard
sudo install -d -m755 "$lib" "$lib/root"
sudo install -m755 "$HOME/a3-arm/sandyard" /usr/local/bin/sandyard
sudo install -m755 "$HOME/a3-arm/sandyard-wall" "$HOME/a3-arm/nono" "$HOME/a3-arm/pixi" "$lib/"
for name in dev etc home proc root run tmp usr var work; do sudo mkdir -p "$lib/root/$name"; done
for name in bin lib lib64 sbin; do sudo ln -sfn "usr/$name" "$lib/root/$name"; done

echo "=== 1. Arm64 cross-compiled tests/omp (including locks) and tests/codex ==="
bash "$HOME/a3-arm/bwrap.sh" load /tmp/a3-bwrap-rule "$lib/nono"
# Cross-compiled Cargo tests bake compile-time CARGO_MANIFEST_DIR / CARGO_TARGET_TMPDIR / CARGO_BIN_EXE_sandyard paths.
sudo mkdir -p "${HOST_REPO_ROOT}/target/aarch64-unknown-linux-gnu/tmp" \
    "${HOST_REPO_ROOT}/target/aarch64-unknown-linux-gnu/debug" \
    "${HOST_REPO_ROOT}/target/nono" \
    "${HOST_REPO_ROOT}/target/pixi" \
    "${HOST_REPO_ROOT}/target/tmp"
sudo chown -R "$(id -u):$(id -g)" "${HOST_REPO_ROOT}"
cp "$HOME/a3-arm/sandyard" "${HOST_REPO_ROOT}/target/aarch64-unknown-linux-gnu/debug/sandyard"
cp "$HOME/a3-arm/sandyard-wall" "${HOST_REPO_ROOT}/target/aarch64-unknown-linux-gnu/debug/sandyard-wall"
cp "$HOME/a3-arm/nono" "${HOST_REPO_ROOT}/target/nono/nono"
cp "$HOME/a3-arm/pixi" "${HOST_REPO_ROOT}/target/pixi/pixi"
t0=$(date +%s)
echo "Running Arm64 tests/omp (excluding systemd/model tests: real_omp, loopback_model, embedded_addon_restored_on_restart)"
"$HOME/a3-arm/test_omp" --skip real_omp --skip loopback_model --skip embedded_addon_restored_on_restart --include-ignored --show-output
t1=$(date +%s)
echo "test_omp_arm64_seconds=$((t1 - t0))"

t0=$(date +%s)
echo "Running Arm64 tests/codex (excluding offline preset binary test: real_codex_in_an_offline_yard; real pinned Codex runs in F190 below)"
"$HOME/a3-arm/test_codex" --skip real_codex_in_an_offline_yard --show-output
t1=$(date +%s)
echo "test_codex_arm64_seconds=$((t1 - t0))"
bash "$HOME/a3-arm/bwrap.sh" remove /tmp/a3-bwrap-rule

sudo install -m644 "$HOME/a3-arm/apparmor-sandyard" /etc/apparmor.d/sandyard
sudo apparmor_parser -r /etc/apparmor.d/sandyard

echo "=== 2. Warm page cache & run unmodified sandyard check (up to 3 attempts) ==="
cat "$lib/sandyard-wall" "$lib/nono" "$lib/pixi" /usr/bin/bwrap >/dev/null
check_ok=0
for attempt in 1 2 3; do
    t0=$(date +%s)
    rc=0
    sandyard check || rc=$?
    t1=$(date +%s)
    echo "sandyard_check_attempt=${attempt} rc=${rc} seconds=$((t1 - t0))"
    if [ "$rc" = 0 ]; then
        check_ok=1
        break
    fi
done

if [ "$check_ok" != 1 ]; then
    echo "=== sandyard check did not pass within 3 attempts; dmesg AppArmor tail ==="
    sudo dmesg | grep -iE 'apparmor|seccomp|nono|bwrap|sandyard' | tail -n 30 || true
    echo "=== Measuring sandyard-wall + nono with 60s timeout ==="
    t0=$(date +%s)
    python3 - <<'PYEOF'
import os, socket, subprocess, tempfile, time
from pathlib import Path
# Direct nono under sandyard-nono / bwrap check (60s timeout)
t0 = time.monotonic()
p = subprocess.run(["/usr/lib/sandyard/nono", "--version"], capture_output=True, text=True)
print(f"nono_version_rc={p.returncode} out={p.stdout.strip()} dt={time.monotonic()-t0:.2f}s")
PYEOF
    exit 1
fi

echo "=== 2b. Run Arm64 tests/omp embedded_addon_restored_on_restart (144,460,184 B size + tamper + restore) ==="
t0=$(date +%s)
addon_ok=0
for attempt in 1 2 3; do
    rc=0
    SANDYARD_TEST_DOOR=1 SANDYARD_TEST_OMP="$HOME/a3-arm/agents/omp" \
      "$HOME/a3-arm/test_omp" embedded_addon_restored_on_restart --exact --include-ignored --show-output \
      2>&1 | tee /tmp/a3-omp-addon-restore.log || rc=$?
    if [ "$rc" = 0 ]; then
        addon_ok=1
        break
    fi
    if ! grep -Eq 'The command did not start in time\.|nono check timed out|doorway check timed out' /tmp/a3-omp-addon-restore.log; then
        exit "$rc"
    fi
    echo "embedded_addon_restored_on_restart_attempt=${attempt} hit TCG startup timeout; retrying"
    sleep 3
done
test "$addon_ok" = 1
grep -Fq 'test embedded_addon_restored_on_restart ... ok' /tmp/a3-omp-addon-restore.log
grep -Fq '1 passed; 0 failed' /tmp/a3-omp-addon-restore.log
skipped=$(awk '/SKIPPED/' /tmp/a3-omp-addon-restore.log)
if [ -n "$skipped" ]; then
    echo "ERROR: embedded_addon_restored_on_restart printed SKIPPED"
    exit 1
fi
t1=$(date +%s)
echo "test_omp_addon_restore_arm64_seconds=$((t1 - t0))"
sudo rm -rf "${HOST_REPO_ROOT}"

echo "=== 3. Run full Arm64 F190 suite through real unmodified sandyard run ==="
export A3_WORK_DIR="$HOME/a3-arm/f190-work"
export A3_SANDYARD="/usr/local/bin/sandyard"
export SANDYARD_TEST_CLAUDE="$HOME/a3-arm/agents/claude"
export SANDYARD_TEST_CODEX="$HOME/a3-arm/agents/codex"
export SANDYARD_TEST_GROK="$HOME/a3-arm/agents/grok"
export SANDYARD_TEST_OMP="$HOME/a3-arm/agents/omp"
python3 -B "$HOME/a3-arm/suite/pc_suite.py" --arch aarch64 --verdict-out /tmp/arm64-verdict.json --observations-out /tmp/arm64-observations.json

echo "=== 4. Guest cleanup verification ==="
units=$(systemctl --user list-units --all --no-legend 'sandyard-*')
test -z "$units"
# 1 says that pgrep looked and found nothing.
code=0
pgrep -a 'bwrap|sandyard-wall|nono' || code=$?
test "$code" = 1
free -m
df -h /
