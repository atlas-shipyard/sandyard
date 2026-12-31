#!/usr/bin/env bash
# Only on a throwaway CI machine. Ubuntu's bwrap profile stacks unpriv_bwrap
# on its children, so nono cannot create its own namespaces in the small yards.
set -euo pipefail
rule=$2
before=$rule.before
shipped=/etc/apparmor.d/bwrap-userns-restrict
key=kernel.apparmor_restrict_unprivileged_userns

profiles() { sudo cat /sys/kernel/security/apparmor/profiles; }
# Save the names and modes of both profiles in the shipped file.
ubuntu_profiles() { profiles | awk '/^(bwrap|unpriv_bwrap) /' | LC_ALL=C sort; }
# No name in $loaded fits the pattern. This file also runs alone in a guest, so it cannot use tests/ci/none.sh.
without() {
    local found
    found=$(awk "/$1/" <<<"$loaded")
    printf '%s\n' "$found"
    test -z "$found"
}

test "$(sysctl -n "$key")" = 1
case "$1" in
    load)
        {
            echo 'abi <abi/4.0>,'
            if [[ -n ${3:-} ]]; then
                # The second path for nono is the checked file outside the small yard.
                echo "profile ci-nono /{run/nono,${3#/}} flags=(unconfined) {"
                echo '  userns,'
                echo '}'
            fi
            echo 'profile ci-bwrap /usr/bin/bwrap flags=(unconfined) {'
            echo '  userns,'
            echo '}'
        } >"$rule"
        ubuntu_profiles >"$before"
        if [[ -s "$before" ]]; then
            grep -q '^bwrap ' "$before"
            grep -Eq '^profile bwrap /usr/bin/bwrap[[:space:]]' "$shipped"
            sudo apparmor_parser -R "$shipped"
        fi
        loaded="$(profiles)"
        without '^(bwrap|unpriv_bwrap|\/usr\/bin\/bwrap) '
        sudo apparmor_parser -r "$rule"
        profiles | grep '^ci-bwrap '
        ;;
    remove)
        sudo apparmor_parser -R "$rule"
        loaded="$(profiles)"
        without '^(ci-|sandyard)'
        if [[ -s "$before" ]]; then sudo apparmor_parser -r "$shipped"; fi
        ubuntu_profiles | cmp - "$before"
        ;;
    *) exit 1 ;;
esac
test "$(sysctl -n "$key")" = 1
