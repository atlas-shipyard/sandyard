# Runs with bash in the duplicate for a test, in an offline yard that sees nothing else. Words:
#   how       `clean`: bring the files of the commit back. `own`: which of the folders on the input hide
#             themselves. `look`: read-only, whether every file is the one of the commit. `take`: receive the
#             files of the owner's commit from the input, and name those that are different now. `put`:
#             write them into their places, which are empty. `compare`: read-only, name them once more.
#   commit    only for `look`: the commit that `clean` has named. For the last three: the owner's files.
#   base      only for `clean`: the commit that the copy began with. For the last three: the same files with
#             the attributes of the owner's commit.
#   owned     only for `clean`: the owner's commits in the copy, with the base.
#   taken     only for `clean`: commits that Sandyard has made there, one on each line.
# and then the start of a Git command that reads the agent's own `.git`.
#
# Every other Git command uses a Git folder of this script. It has no settings, no private lists, no
# filters, no hooks and no marks on files, whatever the agent has written.
#
# The agent can write any bytes under any number into its `.git`, and Git does not notice it everywhere. So
# `clean` takes no object as it is. `take_history` sends the commits through a pack, as a push does: whoever
# receives one gives each object the number of its bytes, and refuses a pack in which one is missing. Every
# file, link, folder and submodule comes from there, and this Git folder is the one that the test gets.
#
# What it prints are records that end with a zero byte. Their first letter says what they are.
set -u -o pipefail
how=$1 commit=$2 base=$3 owned=$4 taken=$5
shift 5
theirs=("$@")
fail() {
    [ -z "${1-}" ] || echo "$1" >&2
    exit 12
}
export LC_ALL=C HOME=/nonexistent GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1 \
    GIT_GRAFT_FILE=/dev/null/grafts GIT_NO_LAZY_FETCH=1 GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL= \
    GIT_ATTR_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY
own=/tmp/own.git
# Where the attributes come from, when that is not the commit itself.
attributes=
if [ "$how" = clean ]; then
    # The history can be large, so it does not go into the memory. The agent cannot know this name.
    read -r name </proc/sys/kernel/random/uuid || fail
    own=$PWD/.git/sandyard-$name
fi
make_own() {
    # Sandyard refuses a project with longer numbers.
    [ ${#1} = 40 ] || fail "Git did not name the commit of the copy."
    /usr/bin/git init -q --bare --template= --object-format=sha1 "$own" || fail
}
# The commit graph is a second list of the commits, and nothing here compares it with them.
git=(/usr/bin/git --no-pager --no-optional-locks "--git-dir=$own" "--work-tree=$PWD"
    -c core.bare=false -c core.commitGraph=false -c core.multiPackIndex=false -c core.fsmonitor=false
    -c core.hooksPath=/dev/null -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null
    -c core.fileMode=true -c core.symlinks=true -c core.ignoreCase=false -c core.autocrlf=false
    -c core.checkStat=default -c core.trustctime=true -c core.untrackedCache=false
    -c core.bigFileThreshold=16m -c index.threads=2 -c submodule.recurse=false
    -c core.logAllRefUpdates=false -c maintenance.auto=false -c gc.auto=0)

# Everything that the last commit, the branches and the tags reach. A replaced object and the private
# names of the agent, such as a stash, do not come along. An error names an object.
take_history() {
    local agents=$PWD/.git/objects head
    "${theirs[@]}" for-each-ref '--format=%(objectname) %(refname)' refs/heads refs/tags refs/remotes \
        >/tmp/refs || fail
    # A project of the owner that begins in the middle of its history. The list has only numbers.
    [ ! -s .git/shallow ] || cp .git/shallow "$own/shallow" || fail
    {
        echo "$commit"
        sed 's/ .*//' /tmp/refs
        # Only to compare with it, when the agent has cut it off.
        GIT_ALTERNATE_OBJECT_DIRECTORIES=$agents "${git[@]}" cat-file -e "$base^{commit}" 2>/dev/null &&
            echo "$base"
    } >/tmp/wanted
    # The folder goes with the test, so no disk has to confirm it. The search for differences between
    # objects would only cost time.
    GIT_ALTERNATE_OBJECT_DIRECTORIES=$agents "${git[@]}" -c pack.threads=2 \
        pack-objects -q --revs --window=0 --delta-base-offset --stdout </tmp/wanted |
        "${git[@]}" -c pack.threads=2 -c core.fsync=none \
            index-pack --stdin --check-self-contained-and-connected >/dev/null &&
        "${git[@]}" cat-file -e "$commit^{commit}" ||
        fail "The history in the agent's copy is damaged: an object is missing, or it is not what its number says."
    sed -E 's/^([^ ]+) (.*)$/create \2 \1/' /tmp/refs | "${git[@]}" update-ref --stdin || fail
    head=$("${theirs[@]}" symbolic-ref -q HEAD)
    case $head in
    refs/heads/*) "${git[@]}" symbolic-ref HEAD "$head" || fail ;;
    *) "${git[@]}" update-ref --no-deref HEAD "$commit" || fail ;;
    esac
}

# The files that Git writes with other bytes than those in the commit, because an attribute of the commit
# says so. There is no setting here that does the same. The records are a name, an attribute and its value.
converted() {
    : >/tmp/converted
    # Without such a file in the commit nothing changes any bytes.
    "${git[@]}" ls-tree -r -z --name-only --full-tree "${attributes:-$commit}" >/tmp/names || fail
    grep -q -z -E '(^|/)\.gitattributes$' /tmp/names || return 0
    # Git changes only files, whatever an attribute says about the name of a link or a submodule.
    sed -z -n '/^100/{s/^[^\t]*\t//;p}' /tmp/tree |
        "${git[@]}" "--attr-source=${attributes:-$commit}" check-attr -z --stdin eol ident working-tree-encoding >/tmp/attributes ||
        fail
    sed -z -n -E 'N;N;/\x00(unspecified|unset)$/d;s/\x00(eol\x00crlf|ident\x00[^\x00]*|working-tree-encoding\x00[^\x00]*)$//;T;p' \
        /tmp/attributes | sort -z -u >/tmp/converted || fail
}

# Fills the list of files from the commit alone. It has no time and no size of any file, so Git reads
# each one. Without attributes Git compares the bytes, and afterwards the list knows which files are right.
fill_index() {
    "${git[@]}" ls-tree -r -z --full-tree "$commit" >/tmp/tree || fail
    "${git[@]}" update-index -z --index-info </tmp/tree || fail
    empty=$("${git[@]}" hash-object -t tree --stdin </dev/null) || fail
    # It ends with 1 when files differ, and names them.
    "${git[@]}" "--attr-source=$empty" update-index -q --refresh >/dev/null 2>&1
    [ $? -le 1 ] || fail "Git could not compare the files with the commit."
    converted
}
different() {
    "${git[@]}" "--attr-source=$1" diff-files --name-only -z --no-renames --ignore-submodules=all
}
# Whether this file has the bytes and the mode that Git writes for it from the commit, as the list of files
# has them. Where an attribute changes the bytes, the bytes in the commit have that number, and Git makes this
# file of them. Nothing on the way may be a link.
written() {
    local path=$1 above=$1 entry mode number perm
    while [[ $above == */* ]]; do
        above=${above%/*}
        [ ! -L "$above" ] || return 1
    done
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    entry=$("${git[@]}" ls-files -s -z -- ":(literal)$path" | tr -d '\0') || fail
    mode=${entry%% *} number=${entry#* } number=${number%% *}
    perm=$(stat -c %a -- "./$path") || fail
    { [ "$mode" = 100755 ] && (( (8#$perm & 0100) != 0 )); } ||
        { [ "$mode" = 100644 ] && (( (8#$perm & 0100) == 0 )); } || return 1
    if [ -z "${again[$path]-}" ]; then
        [ "$("${git[@]}" hash-object --no-filters -- "./$path")" = "$number" ]
        return
    fi
    [ "$("${git[@]}" cat-file blob "$number" | "${git[@]}" hash-object --no-filters --stdin)" = "$number" ] &&
        "${git[@]}" "--attr-source=${attributes:-$commit}" cat-file --filters "$commit:$path" | cmp -s - "./$path"
}
# The files of the commit that an attribute changes.
declare -A again=()
read_converted() {
    local path
    while IFS= read -r -d '' path; do again[$path]=1; done </tmp/converted
}
# Names each file that does not have the bytes or mode of the commit.
wrong_files() {
    local path
    read_converted
    different "$empty" >/tmp/different || fail
    cat /tmp/converted >>/tmp/different || fail
    sort -z -u -o /tmp/different /tmp/different || fail
    while IFS= read -r -d '' path; do
        [ -n "${again[$path]-}" ] && written "$path" || printf 'X%s\0' "$path"
    done </tmp/different
}
# Each record of the input gets this letter.
letter() {
    sed -z "s/^/$1/"
}

# --all sees only the latest stash. Ask for the other entries just as at the start
# of a task. Only full object numbers may reach rev-list on its standard input.
stashes() {
    local has
    has=$("${theirs[@]}" for-each-ref --count=1 \
        '--format=%(if:equals=refs/stash)%(refname)%(then)yes%(end)' refs/stash 2>/tmp/errors) || fail
    [ ! -s /tmp/errors ] || fail "Git could not list the stash."
    : >/tmp/stashes || fail
    [ "$has" = yes ] || return 0
    "${theirs[@]}" log --no-mailmap --no-show-signature --no-notes --no-color --no-decorate \
        -g --format=%H refs/stash -- 2>/tmp/errors | head -c 2097153 >/tmp/stashes || fail "Git could not list the stashes."
    [ ! -s /tmp/errors ] && [ "$(wc -c </tmp/stashes)" -le 2097152 ] ||
        fail "Git could not list the stashes."
    grep -a -v -x -E '[0-9a-f]{40}' /tmp/stashes >/dev/null
    [ $? = 1 ] || fail "Git gave an invalid stash commit."
}

case $how in
clean)
    # Only its number. Whether there is such a commit is asked where it has arrived.
    commit=$("${theirs[@]}" rev-parse -q --verify HEAD) || fail "The copy has no commit."
    printf 'C%s\0' "$commit"
    [ -w .git ] || chmod u+rwx .git || fail
    make_own "$commit"
    take_history

    # What the agent has besides this commit. The list of what is staged is the agent's own.
    printf '%s' "${taken:+$taken$'\n'}" >/tmp/taken || fail
    count() {
        "$@" --not $owned -- >/tmp/commits || fail
        grep -c -v -x -F -f /tmp/taken /tmp/commits
        [ $? -le 1 ] || fail
    }
    printf 'M%s\0' "$(count "${git[@]}" rev-list --ignore-missing "$commit")"
    stashes
    elsewhere=$(count "${theirs[@]}" rev-list --ignore-missing --all "^$commit" --stdin </tmp/stashes) || fail
    printf 'B%s\0' "$elsewhere"
    "${theirs[@]}" diff-index --cached --name-only -z --no-renames --ignore-submodules=none "$commit" -- \
        >/tmp/staged || fail
    letter S </tmp/staged || fail
    if "${git[@]}" cat-file -e "$base^{commit}" 2>/dev/null; then
        "${git[@]}" diff-tree -r -z --name-only --no-renames "$base" "$commit" -- >/tmp/since || fail
        printf 'G%s\0' "$(grep -c -z -E '(^|/)\.gitignore$' /tmp/since)"
        letter P </tmp/since || fail
    fi

    fill_index
    [ -s /tmp/tree ] || fail "The last commit has no files."
    letter T </tmp/tree || fail
    # With the attributes, because they change the bytes of a file that nobody has changed.
    cp "$own/index" /tmp/index || fail
    GIT_INDEX_FILE=/tmp/index "${git[@]}" "--attr-source=$commit" update-index -q --refresh >/dev/null 2>&1
    [ $? -le 1 ] || fail "Git could not compare the files with the commit."
    GIT_INDEX_FILE=/tmp/index "${git[@]}" "--attr-source=$commit" diff-files --name-status -z --no-renames \
        --ignore-submodules=all >/tmp/changed || fail
    # Git can read other bytes than those of the commit from a file that has exactly the bytes that it
    # writes for the commit, such as Windows line ends under a later `.gitattributes`. Nothing of such a
    # file is left out. Only a change of the bytes or the mode can be such a one; a file that is gone or
    # has become something else always counts.
    read_converted
    while IFS= read -r -d '' state && IFS= read -r -d '' path; do
        [ "$state" = M ] && written "$path" || printf 'D%s\0' "$path"
    done </tmp/changed

    # A folder of the commit can have lost the right to write.
    "${git[@]}" ls-tree -r -d -z --name-only --full-tree "$commit" >/tmp/folders || fail
    blocked=
    while IFS= read -r -d '' folder; do
        # Git lists a folder before all its children. Never look past a link.
        case $folder in "$blocked"/*) continue ;; esac
        if [ -L "$folder" ] || [ ! -d "$folder" ]; then
            blocked=$folder
        elif [ ! -w "$folder" ]; then
            chmod u+rwx -- "./$folder" || fail
        fi
    done </tmp/folders
    [ -w . ] || chmod u+rwx . || fail
    # Of these the list only knows that they are the same after Git has changed them back. A new entry has
    # no time, so they are written again.
    if [ -s /tmp/converted ]; then
        declare -A again=()
        while IFS= read -r -d '' path; do again[$path]=1; done </tmp/converted
        while IFS= read -r -d '' entry; do
            [ -z "${again[${entry#*$'\t'}]-}" ] || printf '%s\0' "$entry"
        done </tmp/tree >/tmp/again
        "${git[@]}" update-index -z --index-info </tmp/again || fail
    fi
    "${git[@]}" "--attr-source=$commit" checkout-index -f -a -q || fail "Git could not bring the files back."
    "${git[@]}" "--attr-source=$commit" update-index -q --refresh >/dev/null 2>&1

    # Which files a `.gitignore` of the commit names. Git reads copies of those under a name that
    # nobody can know before, so one that is in no commit does not count.
    read -r name </proc/sys/kernel/random/uuid || fail
    name=.sandyard-$name
    lists=()
    while IFS= read -r -d '' entry; do
        path=${entry#*$'\t'}
        case /$path in */.gitignore) ;; *) continue ;; esac
        case $entry in 100*) ;; *) continue ;; esac
        cp -- "./$path" "./${path%.gitignore}$name" || fail
        lists+=("./${path%.gitignore}$name")
    done </tmp/tree
    ignored=(ls-files -o -i -z "--exclude-per-directory=$name")
    "${git[@]}" "${ignored[@]}" --directory >/tmp/ignored || fail
    # Git also puts together a folder that has nothing but ignored files and is not named itself. Then
    # only those files come along. A folder is named when Git finds the line for it in the commit.
    grep -z '/$' /tmp/ignored >/tmp/whole
    [ $? -le 1 ] || fail
    grep -z -v '/$' /tmp/ignored | letter I
    if [ -s /tmp/whole ]; then
        # With `./`, no name can look like one of the special words of Git.
        sed -z 's,^,./,' /tmp/whole | "${git[@]}" check-ignore -v -n -z --stdin >/tmp/why
        [ $? -le 1 ] || fail
        declare -A listed=()
        for list in "${lists[@]}"; do
            list=${list#./}
            listed[${list%"$name"}.gitignore]=1
        done
        while IFS= read -r -d '' list && IFS= read -r -d '' _ && IFS= read -r -d '' pattern &&
            IFS= read -r -d '' folder; do
            if [ -n "$list" ] && [ -n "${listed[$list]-}" ] && [ "${pattern#!}" = "$pattern" ]; then
                printf 'I%s\0' "${folder#./}"
            else
                "${git[@]}" "${ignored[@]}" -- ":(literal)${folder#./}" | letter I || fail
            fi
        done </tmp/why
    fi
    [ ${#lists[@]} = 0 ] || printf '%s\0' "${lists[@]}" | xargs -0 rm -f -- || fail

    # The Git folder of the test is the one of this script, and nothing of the agent's stays: no hooks, no
    # private lists and no merge that has stopped. Its settings say only what its files need, and who
    # commits.
    who=$("${theirs[@]}" config --get user.name)
    where=$("${theirs[@]}" config --get user.email)
    settings=("${git[@]:0:1}" config --file "$own/config")
    "${settings[@]}" core.bare false || fail
    "${settings[@]}" core.fileMode true || fail
    [ -z "$who" ] || "${settings[@]}" user.name "$who" || fail
    [ -z "$where" ] || "${settings[@]}" user.email "$where" || fail
    for entry in .git/* .git/.[!.]* .git/..?*; do
        [ "$PWD/$entry" = "$own" ] && continue
        if [ ! -L "$entry" ] && [ -d "$entry" ]; then
            find -P "$entry" -type d ! -perm -0700 -exec chmod u+rwx -- {} \; || fail
        fi
        rm -rf -- "$entry" || fail
    done
    mv -- "$own"/* .git/ && rmdir -- "$own" || fail
    ;;
own)
    # Nothing but the `.gitignore` files in the folder itself is asked, and there is no list of files.
    make_own 0000000000000000000000000000000000000000
    top=$PWD
    while IFS= read -r -d '' folder; do
        cd -- "$top/$folder" || fail
        "${git[@]}" "--work-tree=$PWD" ls-files -o -z --exclude-per-directory=.gitignore >/tmp/shown || fail
        [ -s /tmp/shown ] || printf 'O%s\0' "$folder"
    done
    ;;
look)
    make_own "$commit"
    # Of the duplicate, whose objects `clean` has received.
    export GIT_ALTERNATE_OBJECT_DIRECTORIES=$PWD/.git/objects
    # First the commit itself, and the folders that it names, from the names and numbers of the files.
    raw=$("${git[@]}" cat-file commit "$commit" | "${git[@]}" hash-object -t commit --stdin) || fail
    fill_index
    # It writes the list again, and without attributes it keeps knowing which files are right.
    tree=$("${git[@]}" "--attr-source=$empty" write-tree --missing-ok) || fail
    named=$("${git[@]}" cat-file commit "$commit" | sed -n '1s/^tree //p') || fail
    [ "$raw" = "$commit" ] && [ "$tree" = "$named" ] || printf 'X%s\0' "$commit"
    [ "$("${theirs[@]}" rev-parse -q --verify 'HEAD^{commit}')" = "$commit" ] || printf 'XHEAD\0'
    letter T </tmp/tree || fail
    wrong_files
    # And what Git says about everything else, with each `.gitignore` that is there now.
    "${git[@]}" update-ref --no-deref HEAD "$commit" || fail
    "${git[@]}" "--attr-source=$commit" status --porcelain=v1 -z --no-renames --untracked-files=all \
        --ignored=matching --ignore-submodules=all >/tmp/status || fail
    letter L </tmp/status || fail
    ;;
take | put | compare)
    attributes=$base
    if [ "$how" = take ]; then
        # The Git folder of the duplicate is the one of `clean`, and no program of the agent has run since.
        # A list with a missing object is refused, and each object gets the number of its bytes.
        /usr/bin/git --no-pager "--git-dir=$PWD/.git" "${git[@]:5}" -c pack.threads=2 -c core.fsync=none \
            index-pack --stdin --check-self-contained-and-connected >/dev/null ||
            fail "The files of the owner's commit did not arrive."
    fi
    make_own "$commit"
    export GIT_ALTERNATE_OBJECT_DIRECTORIES=$PWD/.git/objects
    fill_index
    if [ "$how" = put ]; then
        # Without `-f`, Git replaces nothing. It makes each folder itself, and stops at a link on the way.
        "${git[@]}" "--attr-source=$attributes" checkout-index -a -q ||
            fail "Git could not write the files of the owner's commit."
    else
        wrong_files
    fi
    ;;
*) fail "Wrong words." ;;
esac
# The last record, so that half an answer is none.
printf 'Z\0'
