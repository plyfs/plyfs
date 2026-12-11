#!/bin/sh
# Debian upgrades pass "upgrade"; RPM upgrades pass a remaining-instance count.
# Only an actual erase should be refused to protect a mounted or managed repo.
set -eu
case "${1:-remove}" in remove|purge|0) ;; *) exit 0 ;; esac
[ "${PLYFS_FORCE_UNINSTALL:-0}" != 1 ] || exit 0

active=""
if [ -r /proc/self/mounts ]; then
    active=$(awk '$3 ~ /^fuse\.plyfs/ || ($3 == "fuse" && $1 ~ /^plyfs-fuse-(ro|overlay)$/) {print $2}' /proc/self/mounts)
fi
if [ -n "$active" ]; then
    printf 'Unmount active PlyFS filesystems before removing the package:\n%s\n' "$active" >&2
    exit 1
fi
[ -x /usr/bin/cowgit ] || exit 0

# The default workspace index belongs to the login user, not the package
# manager. Follow its paths only with that user's permissions. No user shell
# profiles, inherited plugin paths, or user-provided commands are needed.
if command -v getent >/dev/null 2>&1; then
    accounts=$(getent passwd)
else
    accounts=$(cat /etc/passwd)
fi
check_index() {
    [ -f "$2" ] || return 0
    listing=$(cd / && PLYFS_CHECK_INDEX="$2" su -s /bin/sh "$1" -c 'exec /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin COWGIT_GLOBAL_INDEX="$PLYFS_CHECK_INDEX" /usr/bin/cowgit list / --global --tsv') || {
        printf 'Could not inspect CowGit workspaces for %s; removal stopped.\n' "$1" >&2
        exit 1
    }
    if printf '%s\n' "$listing" | awk -F '\t' '$1 == "repo" || $2 == "1" {blocked=1} END {exit !blocked}'; then
        printf 'Removal blocked: %s has an active CowGit mount or a managed repository.\n' "$1" >&2
        printf 'As that user, run cowgit list --global, unmount, and restore managed repositories first.\n' >&2
        exit 1
    fi
}

# Keep an explicitly selected index usable with sudo, but read it as its owner.
override=${COWGIT_GLOBAL_INDEX:-${XDG_STATE_HOME:+$XDG_STATE_HOME/plyfs/cowgit-workspaces.v1.tsv}}
override_uid=""
if [ -n "$override" ] && [ -f "$override" ]; then
    override=$(realpath "$override")
    override_uid=$(stat -c %u "$override")
fi
while IFS=: read -r user _ uid _ _ home _; do
    [ -n "$home" ] || continue
    default="$home/.local/state/plyfs/cowgit-workspaces.v1.tsv"
    check_index "$user" "$default"
    if [ "$override_uid" = "$uid" ] && [ "$default" != "$override" ]; then
        check_index "$user" "$override"
    fi
done <<ACCOUNTS
$accounts
ACCOUNTS
