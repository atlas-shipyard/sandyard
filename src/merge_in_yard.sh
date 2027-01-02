# Runs in the new copy, in an offline yard that sees nothing else. The owner's bundle is the input.
# Words:
#   how      `merge`, or `give`: only put the owner's branch beside the agent's. `busy` is the same
#            when the agent is in the middle of something. `again`: put landed commits of the agent
#            onto the owner's branch.
#   new ref  the owner's new commit, and their branch.
#   ours         the commits of the owner that the copy has got before, the base first.
#   locked       the protected places of this run.
#   placeholders all copy-protected places across Sandyard and every built-in preset, for clearing
#                only empty placeholders that Sandyard itself created and listed in `.git/info/exclude`.
#   again        only for `again`: where the landing ended, and the agent's commits of it, each after its
#                parents.
#   locks        how many locks an interrupted delivery left behind, then their names.
# and then the start of every Git command. Ends with 10 and the list of files at a conflict, with 11
# when files are in the way, with 13 when the branch is open in another worktree, with 14 when it is
# not certain that only the agent's own changes come back, or when they do not fit, and with 15 and
# the NUL-separated list of changed or untracked files in the way.
how=$1 new=$2 ref=$3 ours=$4 locked=$5 placeholders=$6 again=$7
locks=$8
shift 8
while [ "$locks" -gt 0 ]; do
    rm -f -- "$1" || exit 12
    shift
    locks=$((locks - 1))
done
git="$*"
# The same Git with another list of files. The words begin with a clean environment.
own="/usr/bin/env -i GIT_INDEX_FILE=/tmp/index ${git#/usr/bin/env -i }"
fail() {
    [ -z "$1" ] || echo "$1" >&2
    exit 12
}

# A yard that was killed leaves these behind. Nothing else works in this copy.
rm -f .git/index.lock .git/HEAD.lock
$git bundle unbundle - >/dev/null || fail
head=$($git rev-parse -q --verify 'HEAD^{commit}') || fail "The copy has no commit."

# Nobody in the yard can write to the protected places. So what the owner has committed must stand
# there, whatever the agent has committed. Sandyard compares it outside. Each round has a list of
# files of its own: Git deletes what is in it and not in the new commit, and it has no marks that
# tell Git to overlook a file.
restore_locked() {
    for commit in $ours HEAD; do
        $own read-tree "$commit" 2>/dev/null || continue
        for place in $locked; do
            $own "--attr-source=$new" restore --worktree "--source=$new" -- "$place" 2>/dev/null
        done
    done
}

# Only empty placeholders that Sandyard itself made (and listed in `.git/info/exclude`) may be
# cleared. A non-empty file, a link, a committed or staged file, or an empty file that the agent
# created without Sandyard listing it stays in place.
clean_placeholders() {
    for place in $placeholders; do
        [ -z "$($git ls-files -- "$place")" ] || continue
        grep -qxF -e "/$place" .git/info/exclude 2>/dev/null || continue
        if [ ! -L "$place" ] && [ -f "$place" ] && [ ! -s "$place" ]; then
            rm -f -- "$place"
        elif [ ! -L "$place" ] && [ -d "$place" ]; then
            rmdir -- "$place" 2>/dev/null || true
        fi
    done
}

# ------------------------------------------------------------------ only a branch

# Whether the owner's commits can have this name. `old` is what it stands for now. The agent can have
# made it, work on it, or let it stand for another branch.
is_free() {
    $git symbolic-ref -q "$1" >/dev/null && return 1
    old=$($git rev-parse -q --verify "$1^{commit}") || { old='' && return 0; }
    [ "$old" = "$new" ] && return 0
    [ -z "$($git for-each-ref '--format=%(worktreepath)' "$1")" ] || return 1
    case " $ours " in *" $old "*) return 0 ;; esac
    $git merge-base --is-ancestor "$old" "$new"
}
same() { $git diff-tree --quiet "$1" "$2" -- "$place" 2>/dev/null; }
# Whether the agent has nothing of its own in this place.
untouched() {
    $git diff-index --cached --quiet "$head" -- "$place" || return 1
    for commit in $ours; do same "$commit" "$head" && return 0; done
    return 1
}

if [ "$how" = give ] || [ "$how" = busy ]; then
    # Git cannot have `yours` beside `yours/main`, so the number is in the first part.
    n=1 name=refs/heads/yours/${ref#refs/heads/}
    until is_free "$name" && $git update-ref --no-deref "$name" "$new" "$old" 2>/dev/null; do
        n=$((n + 1)) name=refs/heads/yours-$n/${ref#refs/heads/}
        [ $n -lt 100 ] || fail "No name is free for the branch."
    done
    # The agent could not merge a change of a protected place, because Git stops when it cannot
    # write there. So its branch gets that change now, and Git finds nothing to write there later.
    take='' left='' made=''
    for place in $locked; do
        if same "$head" "$new"; then
            :
        elif [ "$how" = give ] && untouched; then
            take="$take $place"
        elif ! same "${ours%% *}" "$new"; then
            left="$left $place"
        fi
    done
    clean_placeholders
    restore_locked
    if [ -n "$take" ]; then
        $own read-tree "$head" || fail
        for place in $take; do
            $own rm -r -q -f --cached --ignore-unmatch -- "$place" || fail
            $git ls-tree -r "$new" -- "$place" | $own update-index --index-info || fail
        done
        tree=$($own write-tree) || fail
        made=$($git commit-tree "$tree" -p "$head" -m "Take over the protected files of the project") || fail
        $git update-ref HEAD "$made" "$head" || fail
        $git reset -q -- $take || fail
    fi
    # The number in the name, the commit, the places that it has, and those that stay for the agent.
    echo "$n ${made:--}$take :$left"
    sync -f .
    exit
fi

# ------------------------------------------------------------------ a landing that was taken away

# Prints the same commit as it is on top of `$tip`, with the files of `$put`: its author, time, encoding
# and message, and no signature, which would be wrong now.
made_again() {
    {
        echo "tree $put"
        echo "parent $tip"
        $git cat-file commit "$1" | sed -n '1,/^$/{/^author /p}'
        echo "committer $($git var GIT_COMMITTER_IDENT)"
        $git cat-file commit "$1" | sed -n '1,/^$/{/^encoding /p}'
        echo
        $git cat-file commit "$1" | sed '1,/^$/d'
    } | $git hash-object -t commit -w --stdin
}

# Prints two numbers: for the author, time and message of a commit, and for each line that it takes
# away from its parent or adds. Only the place of the lines and their neighbours are not in it.
shape() {
    $git cat-file commit "$1" >/tmp/text || return 1
    $git diff-tree -r -p -U0 --no-renames --binary --full-index --no-ext-diff --no-textconv --no-color \
        --ignore-submodules=none "$1^" "$1" -- >/tmp/lines || return 1
    said=$(sed -e '1,/^$/{/^author /b' -e '/^encoding /b' -e '/^$/b' -e 'd' -e '}' /tmp/text |
        $git hash-object --stdin) || return 1
    did=$(sed -e '/^index /d' -e 's/^@@ .*/@@/' /tmp/lines | $git hash-object --stdin) || return 1
    echo "$said $did"
}

# Prints the last of the commits on top of the new one. The first word is where the landing ended.
# Each commit comes back whole, or the owner's branch has exactly the same one, or it is a merge with
# nothing of its own. Whatever else it can be ends this.
put_again() {
    [ "$($git symbolic-ref -q HEAD)" = "$ref" ] || exit 14
    $git merge-base --is-ancestor "$1" "$head" || exit 14
    shift
    # A cherry-pick, an amend and a rebase keep the author and the time. So a commit that has those of
    # one that the owner has taken back can be theirs. If the copy has lost one of the owner's commits,
    # nobody can compare.
    who='%at %ae %an'
    $git rev-list --no-walk --no-merges --no-commit-header "--format=$who" "$@" >/tmp/mine || exit 14
    $git rev-list --no-commit-header "--format=%H $who" $ours --not "$new" -- >/tmp/gone || exit 14
    while IFS= read -r line; do
        case " $* " in *" ${line%% *} "*) ;; *) echo "${line#* }" ;; esac
    done </tmp/gone | sort -u >/tmp/theirs
    sort -u /tmp/mine | comm -12 - /tmp/theirs >/tmp/both || exit 14
    [ ! -s /tmp/both ] || exit 14
    # The same for what the owner's branch has now. Such a commit can be one of these that the owner has
    # kept, a changed one, or only another one of the same second.
    $git rev-list --no-commit-header "--format=%H $who" "$new" --not $ours -- >/tmp/new || exit 14
    grep -F -f /tmp/mine /tmp/new >/tmp/alike
    [ $? -le 1 ] || exit 14
    while IFS= read -r line; do
        if grep -qxF -e "${line#* }" /tmp/mine; then shape "${line%% *}" || exit 14; fi
    done </tmp/alike >/tmp/kept

    tip=$new back=0 there=0 merges=0
    for commit; do
        parents=$($git rev-list --no-walk --parents "$commit" --) || exit 14
        tree=$($git rev-parse -q --verify "$commit^{tree}") || exit 14
        set -- $parents
        case $# in
        2) ;;
        3)
            # A merge brings nothing of its own if Git makes the same of its two parents.
            put=$($git merge-tree --write-tree --no-messages "$2" "$3") || exit 14
            [ "$put" = "$tree" ] || exit 14
            merges=$((merges + 1))
            continue
            ;;
        *) exit 14 ;;
        esac
        shape=$(shape "$commit") || exit 14
        put=$($git merge-tree --write-tree --no-messages "--merge-base=$2" "$tip" "$commit") || exit 14
        line=$(grep -nxF -m 1 -e "$shape" /tmp/kept)
        if [ -n "$line" ]; then
            # The owner can have taken it back again later. And it stands for one commit only.
            [ "$put" = "$($git rev-parse "$tip^{tree}")" ] || exit 14
            sed -i "${line%%:*}d" /tmp/kept || exit 14
            there=$((there + 1))
            continue
        fi
        # Sandyard tells the agent to commit the owner's version of these.
        touched=$($git diff-tree -r --name-only --no-renames "$2" "$commit" -- $locked) || exit 14
        [ -z "$touched" ] || exit 14
        # The same number would count as the commit that the owner has taken back.
        while made=$(made_again "$commit") && [ "$made" = "$commit" ]; do sleep 1; done
        [ -n "$made" ] || exit 14
        # The owner's branch can have it already in another form, such as a squash, or a part of it.
        [ "$(shape "$made")" = "$shape" ] || exit 14
        tip=$made back=$((back + 1))
    done
    # One that looks like these and is the same as none of them.
    [ ! -s /tmp/kept ] || exit 14
    echo "$back $there $merges" >/tmp/back
    echo "$tip"
}

# ------------------------------------------------------------------ a merge

# Prints a commit with the work of both. The first parent of a merge is the agent's.
both() {
    if $git merge-base --is-ancestor "$new" "$1"; then
        echo "$1"
    elif $git merge-base --is-ancestor "$1" "$new"; then
        echo "$new"
    else
        $git merge-tree --write-tree --name-only --no-messages -z "$1" "$new" >/tmp/tree
        case $? in
        0) ;;
        1) exit 10 ;;
        *) exit 12 ;;
        esac
        tree=$(tr '\0' '\n' </tmp/tree | head -n 1)
        $git commit-tree "$tree" -p "$1" -p "$new" -m "Merge the new commits of the project" || exit 12
    fi
}
stop() {
    [ "$1" = 10 ] && cat /tmp/tree
    exit "$1"
}

if [ "$how" = again ]; then
    to=$(put_again $again) || exit $?
else
    to=$(both "$head") || stop $?
fi
# The agent can be on another branch. Its work on the owner's branch gets the new commits too, unless
# the agent has merged them itself. Then it decides what becomes of its other branches. An agent that
# only stands on the owner's commit has not merged anything yet.
if { [ "$to" != "$head" ] || [ "$head" = "$new" ]; } && [ "$($git symbolic-ref -q HEAD)" != "$ref" ] &&
    old=$($git rev-parse -q --verify "$ref^{commit}"); then
    [ -z "$($git for-each-ref '--format=%(worktreepath)' "$ref")" ] || exit 13
    branch=$(both "$old") || stop $?
    $git update-ref "$ref" "$branch" "$old" || fail
fi

# An agent cannot write to the protected places, but it can commit something else for them. And an
# empty placeholder can stand there, from the wall (including from an earlier run with another preset).
clean_placeholders
for place in $locked; do
    $git restore --worktree --ignore-skip-worktree-bits -- "$place" 2>/dev/null
done
# Git would bring back a file that the agent has deleted or renamed, without a word.
$git diff-tree -r -z --name-only --no-renames "$head" "$to" | sort -z >/tmp/changed
$own read-tree "$head" || fail
$own diff-files -z --name-only --diff-filter=D | sort -z | comm -z -12 - /tmp/changed >/tmp/in-the-way
if [ -s /tmp/in-the-way ]; then
    cat /tmp/in-the-way
    exit 11
fi
# Git takes each marked file for a changed one, because it does not compare it.
$git ls-files -z | sort -z | comm -z -12 - /tmp/changed >/tmp/marked
for mark in --no-skip-worktree --no-assume-unchanged; do
    $git update-index -z "$mark" --stdin </tmp/marked || fail
done
# Lists dirty, staged, or untracked/ignored files that collide with `/tmp/changed` as raw
# NUL-delimited bytes so names with line breaks, tabs, quotes, leading dashes, or non-UTF-8
# bytes stay intact. Falls back to exit 11 if Git stopped for another reason (no tab-indented
# file list in stderr) or if no exact path matched (for example a type conflict).
blocked() {
    cat /tmp/said >&2
    LC_ALL=C grep -aq "^$(printf '\t')" /tmp/said || exit 11
    $git update-index -q --refresh >/dev/null 2>&1 || true
    {
        $git diff-files -z --name-only
        $git diff-index --cached -z --name-only "$head"
        $git ls-files -z --others
    } | sort -zu | comm -z -12 - /tmp/changed >/tmp/blocked
    if [ -s /tmp/blocked ]; then
        cat /tmp/blocked
        exit 15
    fi
    exit 11
}
# Nothing is merged here any more. Git only moves the files to the commit that is ready.
if [ "$how" = again ]; then
    $git checkout -q --no-overwrite-ignore -B "${ref#refs/heads/}" "$to" >/dev/null 2>/tmp/said || blocked
    cat /tmp/back
else
    $git merge --ff-only --no-overwrite-ignore --no-autostash --no-squash --no-verify-signatures \
        --no-stat "$to" >/dev/null 2>/tmp/said || blocked
fi
[ "$($git rev-parse HEAD)" = "$to" ] || fail "Git has not moved the files to the merge."
restore_locked
# The old copy is deleted soon, so this one must be on the disk.
sync -f .
