#!/bin/bash
# Runs each case under a real bubblewrap and under proot-next's `bwrap`, and compares what
# they print, what they return and what they leave on the host.
#
#   scripts/bwrap-diff.sh PROOT [CASE-SUBSTRING]
#
# Needs a bubblewrap that works here (REAL, default `bwrap` on PATH), so user namespaces or
# root. PROOT_NO_PTRACE and PROOT_GUEST_STUB select the mode of ours as usual. A case whose
# name starts with `~` differs by design and is listed without counting.
set -u
proot=$(readlink -f "${1:?usage: bwrap-diff.sh PROOT [CASE]}")
only=${2:-}
REAL=${REAL:-$(command -v bwrap)}
top=$(mktemp -d /tmp/bwrap-diff.XXXXXX)
trap 'chmod -R u+rwX "$top" 2> /dev/null; rm -rf "$top"' EXIT
mkdir "$top/bin" "$top/run"
ln -s "$proot" "$top/bin/bwrap"
chmod 700 "$top/run"
export XDG_RUNTIME_DIR="$top/run"
same=0 differ=0 known=0

# What every case finds in its working directory, new for each run.
fixture() {
    chmod -R u+rwX "$top/w" 2> /dev/null
    rm -rf "$top/w"
    mkdir -p "$top/w"/{src/sub,other,home}
    cd "$top/w" || exit 1
    echo a > src/a
    echo b > src/sub/b
    echo o > other/o
    ln -s src link
    chmod 711 other
}

# The system part of a sandbox: enough of it for a shell and the core utilities.
S="--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc"
export S

run() {  # run BWRAP BODY OUT
    fixture
    B=$1 W="$top/w" timeout 20 bash -c "$2" > "$3.out" 2> "$3.err" < /dev/null
    echo "rc=$?" >> "$3.out"
    sed -i -E "s#$top/w#W#g; s#$1#BWRAP#g; s/line [0-9]+: +[0-9]+/line N: PID/" "$3.out" "$3.err"
    cat "$3.out" <(echo "-- stderr") "$3.err" > "$3"
}

c() {  # c NAME BODY
    case "$1" in *"$only"*) ;; *) return ;; esac
    run "$REAL" "$2" "$top/real"
    run "$top/bin/bwrap" "$2" "$top/ours"
    if cmp -s "$top/real" "$top/ours"; then
        same=$((same + 1))
        [ -z "${VERBOSE:-}" ] || { echo "same    $1"; sed 's/^/        /' "$top/real"; }
        return
    fi
    case "$1" in
        '~'*) known=$((known + 1)); echo "known   $1" ;;
        *) differ=$((differ + 1)); echo "DIFFERS $1" ;;
    esac
    [ -n "${QUIET:-}" ] || diff -u --label bubblewrap --label proot-next "$top/real" "$top/ours" | sed 's/^/        /'
}

. "$(dirname "$(readlink -f "$0")")/bwrap-diff-cases.sh"
echo "$same the same, $differ different, $known different by design"
[ "$differ" = 0 ]
