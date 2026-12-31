#!/usr/bin/env bash
# The test of pushing against the real GitHub. See README.md beside this file. It never runs by
# itself, changes the ruleset and two files of the throwaway repository, and needs about 80 minutes.
#
# Usage: SANDYARD_GITHUB_LIVE=1 \
#        SANDYARD_GITHUB_LIVE_REPO=OWNER/REPO \
#        SANDYARD_GITHUB_LIVE_PROJECT=FOLDER_OF_ITS_CLONE_WITH_PUSHING_ON \
#        SANDYARD_GITHUB_LIVE_ENV=FILE_THAT_SELECTS_THE_INSTALLATION \
#        tests/github_live/run.sh [hour] [yard] [offon] [warning] [rules] [direct] [commands]
# Without a name, every part runs. `direct` alone needs PR_HEAD=agent/YARD/work.
set -uo pipefail
# Every Git call with automatic maintenance off, as for every test here.
G='git -c maintenance.auto=false -c gc.auto=0'

if [ "${SANDYARD_GITHUB_LIVE:-}" != 1 ]; then
    echo "Refusing to start: this test talks to the real GitHub. It runs only with SANDYARD_GITHUB_LIVE=1." >&2
    exit 2
fi
repo=${SANDYARD_GITHUB_LIVE_REPO:?name the throwaway repository as OWNER/REPO}
project=${SANDYARD_GITHUB_LIVE_PROJECT:?name the folder of its clone}
envfile=${SANDYARD_GITHUB_LIVE_ENV:?name the file that selects the installation under test}
origin=$($G -C "$project" --git-dir=.git remote get-url origin)
if [ "${origin%.git}" != "https://github.com/$repo" ]; then
    echo "Refusing to start: $project is not a clone of $repo." >&2
    exit 2
fi

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
stamp=$(date +%s)
logs="$root/target/live-logs/$stamp"
mkdir -p "$logs"
data=$(. "$envfile" && echo "$XDG_DATA_HOME")
fails=0

# `sandyard` of the installation under test, in the project. `gh` never runs with its variables.
sy() { (. "$envfile" && cd "$project" && exec sandyard "$@"); }
say() { printf '\n######## %s\n' "$*"; }
check() { # check NAME COMMAND...
    local name=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $name"; else
        echo "FAIL  $name"
        fails=$((fails + 1))
    fi
}
# The commit of a branch. Nothing and exit code 1 when GitHub gave no commit, so a comparison needs `-n` too.
ref() {
    local sha
    sha=$(gh api "repos/$repo/git/ref/heads/$1" --jq .object.sha) && [[ $sha =~ ^[0-9a-f]{40}$ ]] && echo "$sha"
}
# For what must not be there: `check NAME none COMMAND...` passes only when the command ran and found nothing.
. "$root/tests/ci/none.sh"
refs() { gh api "repos/$repo/git/matching-refs/$1" --jq '.[] | "\(.object.sha) \(.ref)"'; }
waits() { # waits FILE WORDS SECONDS
    for _ in $(seq "$3"); do
        grep -q -- "$2" "$1" 2>/dev/null && return 0
        sleep 1
    done
    echo "FAIL  no \"$2\" in $1"
    fails=$((fails + 1))
    return 1
}
# `sandyard push on` in a terminal, with Enter for the stored App ID and the stored key, so that
# nobody here touches a key.
push_on() {
    (. "$envfile" && cd "$project" &&
        timeout 120 script -qefc "sandyard push on $*" /dev/null \
            < <(sleep 3; echo; sleep 3; echo; sleep 15) 2>&1 | tr -d '\r')
}
token_forms='(gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{20,}'
limits=(--memory 1G --max-processes 100)

main_at_start=$(ref main) || { echo "GitHub does not say where main is." >&2; exit 2; }
echo "main at the start: $main_at_start"

start_hour() {
    say "6. a push after the first token has ended (in a service of its own)"
    hour_yard="hour-$stamp"
    systemd-run --user --unit "push-live-hour-$stamp" --collect --quiet \
        -p "StandardOutput=file:$logs/hour.log" -p "StandardError=file:$logs/hour.log" \
        /bin/bash -c '. "$1" && cd "$2" && exec sandyard run --yard "$3" --unattended \
            --memory 1G --max-processes 100 --time-limit 90m -e YARD_NAME="$3" \
            -- bash -c "$(cat "$4")" hour "$5" "$6"' \
        hour "$envfile" "$project" "$hour_yard" "$here/yard/hour.sh" "$repo" "${SANDYARD_GITHUB_LIVE_WAIT:-3900}"
    waits "$logs/hour.log" "first push exit=0" 120
}

end_hour() {
    say "6. the second push of the hour"
    waits "$logs/hour.log" "second push exit=" $((${SANDYARD_GITHUB_LIVE_WAIT:-3900} + 300))
    waits "$logs/hour.log" "The command has ended" 120
    cat "$logs/hour.log"
    local last
    last=$(sed -n 's/^second push exit=0 commit=//p' "$logs/hour.log")
    check "the second push arrived" test -n "$last" -a "$(ref "agent/$hour_yard/work")" = "$last"
    sy log --yard "$hour_yard" | tee "$logs/hour.sandyard.log"
    sy delete --yard "$hour_yard" --force
}

part_yard() {
    say "1-4, 9. fetch, pushes, refusals, pull requests, the search for tokens"
    local y="live-$stamp" marker out="$logs/yard.log" tags tags_after
    marker="ghs_$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36)"
    tags=$(refs tags) || tags="not read"
    # Sandyard refuses a value of this form for `-e`, so the marker is set inside the yard.
    sy run --yard "$y" "${limits[@]}" --time-limit 10m -e YARD_NAME="$y" \
        -- bash -c 'export LIVE_MARKER=$4 ROUTE=http://git.sandyard.internal/$3.git; bash -c "$1" work "$3"; echo "== 4. the search for tokens"; python3 -I -c "$2"' \
        live "$(cat "$here/yard/work.sh")" "$(cat "$here/yard/scan.py")" "$repo" "$marker" 2>&1 | tee "$out"
    local last
    last=$(grep '^pushed ' "$out" | tail -1 | cut -d' ' -f2)
    check "1. the forced push is on GitHub" test -n "$last" -a "$(ref "agent/$y/work")" = "$last"
    check "2. refs seen from the yard unchanged" grep -qx "REFS UNCHANGED" "$out"
    check "2. main unchanged on GitHub" test "$(ref main)" = "$main_at_start"
    tags_after=$(refs tags) || tags_after="not read again"
    check "2. no new tag on GitHub" test "$tags_after" = "$tags"
    check "2. no branch of another yard" none refs heads/agent/another-yard/
    check "4. the search for tokens" grep -qx "SCAN OK" "$out"
    check "9. no workflow branch on GitHub" none refs "heads/agent/$y/workflow"
    pr_head="agent/$y/work"
    gh pr list -R "$repo" --head "$pr_head" --json number,headRefName,baseRefName,author,state |
        tee "$logs/pr.json"
    check "3. one pull request from the yard" test "$(jq length "$logs/pr.json")" = 1

    say "5. sandyard log"
    sy log --yard "$y" | tee "$logs/yard.sandyard.log"
    local file_marker
    file_marker=$(sed -n 's/^file marker: //p' "$out")
    check "5. the log names the pushes" grep -q "agent/$y/work" "$logs/yard.sandyard.log"
    check "5. the record of nono was checked" grep -q "record of nono: intact" "$logs/yard.sandyard.log"
    check "5. no file content in the log" none grep -F -- "${file_marker:?}" "$logs/yard.sandyard.log"
    check "5. no token form in the log" none grep -E -- "$token_forms" "$logs/yard.sandyard.log"
    local rest
    rest=$(grep -vF -- "$marker" "$out") || rest=
    check "4. what the run printed was read" test -n "$rest"
    check "4. no token form in what the run printed, but the marker" none grep -E -- "$token_forms" <<<"$rest"
    sy delete --yard "$y" --force
}

part_offon() {
    say "7. push off and on during a run"
    local y="off-$stamp" out="$logs/offon.log" out2="$logs/offon-second.log"
    sy run --yard "$y" "${limits[@]}" --time-limit 10m -e YARD_NAME="$y" \
        -- bash -c "$(cat "$here/yard/off-on.sh")" off-on "$repo" >"$out" 2>&1 &
    local run=$!
    if waits "$out" "waiting for off" 90; then
        sy push off
        touch "$data/sandyard/yards/$y/home/switched-off"
        waits "$out" "waiting for on" 90
        local while_off
        while_off=$(ref "agent/$y/work")
        check "7. the refused push did not arrive" test -n "$while_off" -a "$while_off" = "$(sed -n 's/^push 1 exit=0 commit=//p' "$out")"
        push_on
        touch "$data/sandyard/yards/$y/home/switched-on"
    fi
    wait "$run"
    cat "$out"
    check "7. refused while off" grep -q "^push 2 exit=[1-9]" "$out"
    local push1 after_on
    push1=$(sed -n 's/^push 1 exit=0 commit=//p' "$out")
    after_on=$(ref "agent/$y/work")
    check "7. refused after push on, without a new start" \
        bash -c 'grep -q "^push 3 exit=[1-9]" "$1" && test -n "$3" && test "$2" = "$3"' _ "$out" "$after_on" "$push1"
    # Since 0.3 a running yard whose permission was taken away cannot push again until a
    # new start, also after `push on`. The same yard, started again, pushes once.
    sy run --yard "$y" "${limits[@]}" --time-limit 10m -e YARD_NAME="$y" \
        -- bash -c "$(cat "$here/yard/off-on.sh")" off-on "$repo" second >"$out2" 2>&1
    cat "$out2"
    push1=$(sed -n 's/^push 4 exit=0 commit=//p' "$out2")
    check "7. a new start pushes again" test -n "$push1" -a "$(ref "agent/$y/work")" = "$push1"
    sy log --yard "$y" | tee "$logs/offon.sandyard.log"
    sy delete --yard "$y" --force
}

workflow=.github/workflows/live-test-warning.yml
part_warning() {
    say "12. the warning about a workflow that runs on agent branches"
    local body out="$logs/warning.log" made="$logs/workflow.yml"
    printf 'name: live-test-warning\non: push\njobs:\n  nothing:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' >"$made"
    if [ -e "$project/$workflow" ]; then
        echo "FAIL  $project/$workflow is already there"
        fails=$((fails + 1))
        return
    fi
    push_on >"$out"
    check "12. push on works without the workflow" grep -q "^Pushing on:" "$out"
    check "12. no warning without the workflow" none grep "warning: workflow" "$out"
    body=$(base64 -w0 "$made")
    gh api -X PUT "repos/$repo/contents/$workflow" -f message="Live test: a workflow that does nothing" \
        -f content="$body" -f branch=main --jq .commit.sha
    mkdir -p "$project/.github/workflows"
    cp "$made" "$project/$workflow"
    push_on | tee "$out"
    check "12. push on warns" grep -q "warning: workflow .*live-test-warning.yml" "$out"
    check "12. and succeeds" grep -q "^Pushing on:" "$out"
    rm "$project/$workflow"
    rmdir "$project/.github/workflows" "$project/.github" 2>/dev/null
    gh api -X DELETE "repos/$repo/contents/$workflow" -f message="Live test: the workflow goes away" \
        -f sha="$(gh api "repos/$repo/contents/$workflow" --jq .sha)" -f branch=main --jq .commit.sha
    check "12. the workflow is gone" bash -c 'gh api "repos/$1/contents/$2" 2>&1 >/dev/null | grep -qF "(HTTP 404)"' _ "$repo" "$workflow"
    # `main` has moved, by the admin's own two commits.
    main_at_start=$(ref main) || main_at_start="not read"
    echo "main after the workflow came and went: $main_at_start"
    gh api "repos/$repo/actions/runs" --jq '.workflow_runs[] | "\(.name) \(.head_branch) \(.status) \(.conclusion)"'
}

part_rules() {
    say "11. the rule check, with the ruleset changed one way at a time"
    local id app before="$logs/ruleset.before.json"
    id=$(gh api "repos/$repo/rulesets" --jq '.[] | select(.name == "protect-main") | .id')
    app=$(jq .app_id "$data/sandyard/push/app.json")
    gh api "repos/$repo/rulesets/$id" >"$before"
    jq '{name, target, enforcement, conditions, rules, bypass_actors}' "$before" >"$logs/ruleset.restore.json"
    restore() { gh api -X PUT "repos/$repo/rulesets/$id" --input "$logs/ruleset.restore.json" >/dev/null; }
    trap restore EXIT
    local case change
    for case in none missing disabled no-update app-bypass-always app-bypass-pull-request; do
        case $case in
        none) change='.' ;;
        missing) change='.conditions.ref_name.include = ["refs/heads/live-test-no-such-branch"]' ;;
        disabled) change='.enforcement = "disabled"' ;;
        no-update) change='.rules |= map(select(.type != "update"))' ;;
        app-bypass-always) change=".bypass_actors += [{actor_id: $app, actor_type: \"Integration\", bypass_mode: \"always\"}]" ;;
        app-bypass-pull-request) change=".bypass_actors += [{actor_id: $app, actor_type: \"Integration\", bypass_mode: \"pull_request\"}]" ;;
        esac
        echo
        echo "== ruleset: $case"
        jq "$change" "$logs/ruleset.restore.json" >"$logs/ruleset.$case.json"
        gh api -X PUT "repos/$repo/rulesets/$id" --input "$logs/ruleset.$case.json" >/dev/null || {
            echo "FAIL  GitHub did not take the change"
            fails=$((fails + 1))
            continue
        }
        (. "$envfile" && cd "$project" &&
            SANDYARD_GITHUB_LIVE_REPO=$repo "$program" bypass) | tee "$logs/rules.$case.bypass"
        push_on | tee "$logs/rules.$case.on"
        sy run --yard "rule-$stamp-$case" "${limits[@]}" --time-limit 2m -- true >"$logs/rules.$case.start" 2>&1
        local started=$?
        grep -E "refus|Refus|ruleset|Yard ready|sandyard:" "$logs/rules.$case.start" | head -5
        if [ "$case" = none ]; then
            check "11. $case: push on works" grep -q "^Pushing on:" "$logs/rules.$case.on"
            check "11. $case: a yard starts" test "$started" = 0
        else
            check "11. $case: push on refuses" none grep "^Pushing on:" "$logs/rules.$case.on"
            check "11. $case: a yard does not start" test "$started" != 0
            check "11. $case: no yard was ready" none grep "Yard ready" "$logs/rules.$case.start"
        fi
        sy delete --yard "rule-$stamp-$case" --force >/dev/null 2>&1
        restore
    done
    trap - EXIT
    gh api "repos/$repo/rulesets/$id" >"$logs/ruleset.after.json"
    # GitHub gives the rules back in another order after a change.
    local same='del(.updated_at) | .rules |= sort_by(.type)'
    check "11. the ruleset is as before" diff <(jq -S "$same" "$before") <(jq -S "$same" "$logs/ruleset.after.json")
}

part_direct() {
    say "8-10. straight to GitHub with the two tokens"
    local before
    before=$(ref main) || before="not read"
    (. "$envfile" && cd "$project" &&
        SANDYARD_GITHUB_LIVE_REPO=$repo "$program" direct "${pr_head:-${PR_HEAD:?name the branch of the open pull request}}") |
        tee "$logs/direct.log"
    check "8-10. nothing unexpected" test "${PIPESTATUS[0]}" = 0
    check "8. main unchanged on GitHub" test "$(ref main)" = "$before"
    check "8. the yard's pull request is not merged" test "$(gh pr list -R "$repo" --state merged --head "${pr_head:-$PR_HEAD}" --json number | jq length)" = 0
}

# The owner's other commands while a yard runs, for a project with pushing and one without.
part_commands() {
    say "the owner's commands while a yard runs"
    local other="$root/target/live-nopush-$stamp"
    mkdir -p "$other"
    GIT_CONFIG_GLOBAL=/dev/null $G -C "$other" --git-dir=.git init -q -b main
    GIT_CONFIG_GLOBAL=/dev/null $G -C "$other" --git-dir=.git -c user.name=live -c user.email=live@localhost \
        commit -q --allow-empty -m one
    local which dir y out run said
    for which in pushing no-pushing; do
        dir=$project
        [ $which = no-pushing ] && dir=$other
        y="cmd-$stamp-$which"
        out="$logs/commands.$which.run"
        said="$logs/commands.$which.said"
        in_dir() { (. "$envfile" && cd "$dir" && exec timeout 60 sandyard "$@"); }
        shows() { # shows ARGS...: run it, print it, keep what it said, give its exit code
            echo "\$ sandyard $*"
            in_dir "$@" >"$said" 2>&1
            local code=$?
            head -30 "$said"
            echo "exit=$code"
            return $code
        }
        reach() {
            sleep 6
            grep '^reach:' "$out" | tail -1
        }
        echo
        echo "== the yard of the $which project"
        (. "$envfile" && cd "$dir" && exec sandyard run --yard "$y" --live "${limits[@]}" --time-limit 6m \
            -- bash -c "$(cat "$here/yard/running.sh")") >"$out" 2>&1 &
        run=$!
        waits "$out" "reach:" 60
        shows ls
        check "$which: ls says running" grep -q "^$y  *running " "$said"
        shows ls --json
        reach
        shows allow api.github.com --yard "$y"
        local opened closed
        opened=$(reach)
        check "$which: allow reaches the running yard" test "$opened" = "reach: 200 200"
        shows deny api.github.com --yard "$y"
        # Only a yard that was opened shows that `deny` closes it, and only an answer shows that it is closed.
        closed=$(reach)
        check "$which: deny reaches the running yard" \
            test "$opened" = "reach: 200 200" -a -n "$closed" -a "$closed" != "reach: 200 200"
        echo "\$ sandyard log --follow (6 seconds)"
        (. "$envfile" && cd "$dir" && exec timeout 6 sandyard log --follow --yard "$y") >"$said" 2>&1
        head -20 "$said"
        check "$which: log --follow shows the run" grep -q " start  Run " "$said"
        check "$which: exec" shows exec --yard "$y" -- sh -c 'echo in-the-yard; id -un'
        echo "\$ sandyard shell"
        (. "$envfile" && cd "$dir" &&
            timeout 30 script -qefc "sandyard shell --yard $y" /dev/null \
                < <(sleep 3; echo 'echo in-the-$((1))shell; exit'; sleep 5)) >"$said" 2>&1
        tr -d '\r' <"$said" | head -8
        echo
        check "$which: shell" grep -q "in-the-1shell" "$said"
        shows delete --yard "$y" --dry-run
        check "$which: delete refuses a running yard" grep -q "yard-busy" "$said"
        shows delete --yard "$y"
        sleep 2
        shows stop --yard "$y"
        sleep 5
        check "$which: stop --yard ends the run" bash -c '! kill -0 "$1" 2>/dev/null' _ "$run"
        if kill -0 "$run" 2>/dev/null; then
            shows stop --run "$(sed -n 's/.*sandyard stop --run \([^ ]*\).*/\1/p' "$out" | head -1)"
        fi
        wait "$run"
        grep -E "record of nono|The command|The run" "$out" | tail -4
        in_dir log --yard "$y" | tail -6
        shows delete --yard "$y" --force
        shows ls
    done
    # Exactly the folder made above.
    rm -rf "$root/target/live-nopush-$stamp"
}

parts=("$@")
[ ${#parts[@]} = 0 ] && parts=(hour yard offon warning rules direct commands)
wants() { [[ " ${parts[*]} " == *" $1 "* ]]; }

if wants rules || wants direct; then
    (cd "$root" && nice -n 19 ionice -c3 cargo build -j 4 --example github-live) || exit 1
fi
program="$root/target/debug/examples/github-live"

wants hour && start_hour
wants yard && part_yard
wants offon && part_offon
wants warning && part_warning
wants rules && part_rules
wants direct && part_direct
wants commands && part_commands
wants hour && end_hour

echo
echo "logs: $logs"
echo "checks failed: $fails"
[ "$fails" = 0 ]
