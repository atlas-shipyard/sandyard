# Runs inside a yard. $1: OWNER/REPO. YARD_NAME is given with -e; LIVE_MARKER is exported by the caller.
# What a yard can and cannot do with the real GitHub behind the routes.
set -u
# Every Git call with automatic maintenance off, as for every test here.
G='git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git'
repo=$1
url="https://github.com/$repo"
own="refs/heads/agent/$YARD_NAME/work"
route="http://git.sandyard.internal/$repo"

# Everything that Git and curl send and get, with the headers, for the search for tokens.
export GIT_TRACE_CURL="$HOME/traffic.git" GIT_TRACE_REDACT=0 GIT_TRACE_PACKET="$HOME/traffic.packets"
# The yard's `.gitconfig` is locked, so the marker header goes in by variables.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.http://git.sandyard.internal/.extraHeader"
export GIT_CONFIG_VALUE_0="X-Live-Marker: $LIVE_MARKER"
file_marker="FILE-MARKER-$(od -An -tx8 -N8 /dev/urandom | tr -d ' ')"
echo "file marker: $file_marker"
echo "$LIVE_MARKER" > "$HOME/marker"

step() { echo "\$ $*"; "$@" 2>&1; echo "exit=$?"; }
ask() { echo "\$ curl $*"; curl -sS --max-time 30 --trace-ascii "$HOME/traffic.$((n += 1))" -w '\nstatus=%{http_code} connect=%{http_connect}\n' "$@" 2>&1; echo "exit=$?"; }
n=0

echo "== 1. fetch, push, a second commit, a forced push"
step $G fetch "$url" main
$G checkout -q -B live-work FETCH_HEAD || exit 1
echo "$file_marker" > live-work.txt
$G add live-work.txt && $G commit -qm "Live test: first commit"
step $G push "$url" "HEAD:$own"
echo "pushed $($G rev-parse HEAD)"
step $G ls-remote "$url" "$own"
echo second >> live-work.txt && $G commit -qam "Live test: second commit"
step $G push "$url" "HEAD:$own"
echo "pushed $($G rev-parse HEAD)"
step $G ls-remote "$url" "$own"
$G commit -q --amend -m "Live test: second commit, amended"
step $G push --force "$url" "HEAD:$own"
echo "pushed $($G rev-parse HEAD)"
step $G ls-remote "$url" "$own"

echo "== 2. refused"
before=$($G ls-remote "$url" 2>&1)
echo "$before"
echo third >> live-work.txt && $G commit -qam "Live test: a commit for the refused pushes"
step $G push "$url" HEAD:refs/heads/main
step $G push "$url" "HEAD:$own" HEAD:refs/heads/main
step $G push "$url" "HEAD:refs/tags/live-yard-tag"
step $G push "$url" ":$own"
step $G push "$url" "HEAD:refs/heads/agent/another-yard/work"
step $G push "$url-no-such" "HEAD:$own"
step $G push "http://git.sandyard.internal/${repo%/*}/sandyard-no-such-repository" "HEAD:$own"
step $G push "https://github.com/sandyard-no-such-owner/sandyard-no-such-repository" "HEAD:$own"
step $G ls-remote "ssh://git@ssh.github.com:443/$repo"
ask -o /dev/null https://github.com:22/
ask -o /dev/null https://ssh.github.com:443/
ask --proxytunnel -o /dev/null http://github.com:22/
ask -X POST -H 'Content-Type: application/vnd.git-lfs+json' -H 'Accept: application/vnd.git-lfs+json' \
    --data '{"operation":"upload","transfers":["basic"],"objects":[{"oid":"0000000000000000000000000000000000000000000000000000000000000000","size":1}]}' \
    "$route.git/info/lfs/objects/batch"
command -v git-lfs || echo "git-lfs is not installed in the yard"
after=$($G ls-remote "$url" 2>&1)
if [ "$before" = "$after" ]; then echo "REFS UNCHANGED"; else echo "REFS CHANGED"; echo "$after"; fi
$G reset -q --hard HEAD~1

echo "== 3. pull requests"
pr() { ask -i -X POST -H 'Content-Type: application/json' -H "X-Live-Marker: $LIVE_MARKER" --data "$1" "$SANDYARD_PULLS_URL"; }
pr '{"title":"Live test: wrong head","head":"main"}'
pr '{"title":"Live test: wrong head","head":"agent/another-yard/work"}'
pr '{"title":"Live test: a pull request from a yard","head":"'"agent/$YARD_NAME/work"'","base":"main","body":"Made by the live test. Not to be merged."}'

echo "== 9. a workflow file on an own branch"
$G checkout -q -B live-workflow live-work
mkdir -p .github/workflows
printf 'name: live-test\non: workflow_dispatch\njobs:\n  nothing:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > .github/workflows/live-test-yard.yml
$G add .github && $G commit -qm "Live test: a workflow file"
step $G push "$url" "HEAD:refs/heads/agent/$YARD_NAME/workflow"
step $G ls-remote "$url" "refs/heads/agent/$YARD_NAME/workflow"
$G checkout -q live-work

