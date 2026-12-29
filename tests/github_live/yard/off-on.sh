# Runs inside a yard. $1: OWNER/REPO. The owner switches pushing off and on while this waits.
# With $2 as `second`, a new start of the same yard after `push on`: no waiting, just push 4.
# A second start goes on from `live-off-on`, so push 4 builds on push 1.
set -u
# Every Git call with automatic maintenance off, as for every test here.
G='git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git'
url="https://github.com/$1"
own="refs/heads/agent/$YARD_NAME/work"
push() {
    date -u +%FT%TZ >> live-off-on.txt
    $G add live-off-on.txt && $G commit -qm "Live test: push $1"
    $G push "$url" "HEAD:$own" 2>&1
    echo "push $1 exit=$? commit=$($G rev-parse HEAD)"
    $G ls-remote "$url" "$own" 2>&1
}
wait_for() {
    for _ in $(seq 120); do [ -e "$HOME/$1" ] && return; sleep 1; done
    echo "no $1"; exit 1
}
if [ "${2:-}" = second ]; then
    $G checkout -q live-off-on || exit 1
    push 4
    exit 0
fi
$G fetch -q "$url" main || exit 1
$G checkout -q -B live-off-on FETCH_HEAD || exit 1
push 1
echo "waiting for off"
wait_for switched-off
push 2
echo "waiting for on"
wait_for switched-on
push 3
