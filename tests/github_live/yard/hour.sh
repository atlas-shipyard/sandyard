# Runs inside a yard: push, wait longer than a GitHub token lives (one hour), push again.
# $1: OWNER/REPO, $2: seconds to wait.
set -u
# Every Git call with automatic maintenance off, as for every test here.
G='git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git'
url="https://github.com/$1"
branch="agent/$YARD_NAME/work"
$G fetch -q "$url" main || exit 1
$G checkout -q -B live-hour FETCH_HEAD || exit 1
date -u +%FT%TZ
date -u +%FT%TZ > live-hour.txt
$G add live-hour.txt && $G commit -qm "Live test: before the hour" || exit 1
$G push "$url" "HEAD:refs/heads/$branch" 2>&1
echo "first push exit=$? commit=$($G rev-parse HEAD)"
sleep "$2"
date -u +%FT%TZ
date -u +%FT%TZ >> live-hour.txt
$G commit -qam "Live test: after the hour" || exit 1
$G push "$url" "HEAD:refs/heads/$branch" 2>&1
echo "second push exit=$? commit=$($G rev-parse HEAD)"
$G ls-remote "$url" "refs/heads/$branch"
