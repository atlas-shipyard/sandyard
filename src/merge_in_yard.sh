# Runs in the new copy, in an offline yard that sees nothing else. The owner's bundle is the input.
# Words:
#   how      `merge`, or `give`: only put the owner's branch beside the agent's. `busy` is the same
#            when the agent is in the middle of something.
#   new ref  the owner's new commit, and their branch.
#   ours     the commits of the owner that the copy has got before, the base first.
#   locked   the protected places.
# and then the start of every Git command. Ends with 10 and the list of files at a conflict, with 11
# when files are in the way, and with 13 when the branch is open in another worktree.
how=$1 new=$2 ref=$3 ours=$4 locked=$5
shift 5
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

if [ "$how" != merge ]; then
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

to=$(both "$head") || stop $?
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
# empty file can stand there, from the wall. Both would be in the way of the merge.
for place in $locked; do
    if [ -f "$place" ] && [ ! -s "$place" ] && [ -z "$($git ls-files -- "$place")" ]; then
        rm -f "$place"
    fi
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
# Nothing is merged here any more. Git only moves the files to the commit that is ready.
$git merge --ff-only --no-overwrite-ignore --no-autostash --no-squash --no-verify-signatures \
    --no-stat "$to" >/dev/null || exit 11
[ "$($git rev-parse HEAD)" = "$to" ] || fail "Git has not moved the files to the merge."
restore_locked
# The old copy is deleted soon, so this one must be on the disk.
sync -f .
