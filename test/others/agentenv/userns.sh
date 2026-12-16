#!/bin/sh
# Run as root in a disposable VM with a private mount namespace and static BusyBox.
# Build the static child first: cc -static -o loop loop.c
set -eu

criu=$(command -v "${CRIU:-criu}")
work=$(mktemp -d "$PWD/ns.XXXXXX")
box=$work/box
pid=
cleanup()
{
	if [ -n "$pid" ]; then
		kill -KILL "$pid" 2>/dev/null || :
	fi
	if [ -d "$work/images" ]; then
		grep -h 'Error ' "$work"/images/*.log 2>/dev/null || :
	fi
	umount "$box" 2>/dev/null || :
	rm -rf "$work"
}
trap cleanup EXIT
chmod 755 "$work"
mkdir "$work/images" "$box" "$box/proc" "$box/old" "$box/tmp"
chmod 1777 "$box/tmp"
cp "$(command -v busybox)" "$box/busybox"
cp "$1" "$box/loop"
mount --bind "$box" "$box"
# Expand the positional argument in the child mount namespace.
# shellcheck disable=SC2016
unshare --user --mount --map-users=0:100000:65536 --map-groups=0:100000:65536 \
	--setuid 0 --setgid 0 --pid --fork setsid sh -ec '
	mount --bind "$1" "$1"
	cd "$1"
	mount -t proc proc proc
	pivot_root . old
	/busybox umount -l /old
	exec /loop <&- >&- 2>&-
' sh "$box" &
leader=$!
for _ in $(seq 1 100); do
	pid=$(xargs <"/proc/$leader/task/$leader/children")
	if [ -n "$pid" ] && grep -qx loop "/proc/$pid/comm"; then
		break
	fi
	sleep 0.02
done
check_map()
{
	for type in uid gid; do
		awk -v base="$1" '$1 == 0 && $2 == base && $3 == 65536 {ok=1} END {exit !ok}' \
			"/proc/$pid/${type}_map"
	done
}
check_map 100000
"$criu" dump -t "$pid" -D "$work/images" -o dump.log -v4
pid=
wait "$leader" || :
"$criu" restore --root "$box" -D "$work/images" -o restore.log -v4 --pidfile "$work/pid" -d --userns-base 200000
pid=$(cat "$work/pid")
check_map 200000
echo "PASS  restored UID and GID ranges at 200000"
