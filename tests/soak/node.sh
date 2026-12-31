#!/bin/bash
# One end of the soak run, inside of a container: brings the tunnel up with
# awg-quick, serves a file to the other end, fetches the one from there and
# prints a line a minute. Started by `mise run soak`.
set -u

# The kernel module of the host would be used instead of the daemon; its directory
# is hidden by whoever starts the container.
cat >/usr/local/bin/ip <<'IP'
#!/bin/sh
case "$*" in "link add "*" type amneziawg") exit 1 ;; esac
exec /sbin/ip "$@"
IP
chmod +x /usr/local/bin/ip

export WG_QUICK_USERSPACE_IMPLEMENTATION="$DAEMON"
awg-quick up /soak/awg0.conf || exit 1
pid="$(pidof "$DAEMON")" || {
	echo "event=no-daemon"; exit 1
}
nc -lk -p 5000 -e cat /soak/data &
want="$(sha256sum </soak/data)"

for _ in $(seq 30); do ping -c 1 -W 1 "$OTHER" >/dev/null && break; done

good=0 bad=0 lost=0 next=0
while true; do
	if ! kill -0 "$pid" 2>/dev/null; then
		echo "time=$(date +%s) event=daemon-died"
		exit 1
	fi
	got="$(nc -w 30 "$OTHER" 5000 </dev/null | sha256sum)"
	if [ "$got" = "$want" ]; then good=$((good + 1)); else bad=$((bad + 1)); fi
	replies="$(ping -q -c 5 -W 2 -s $((RANDOM % 1300)) "$OTHER" | sed -n 's/.* \([0-9]*\) packets received.*/\1/p')"
	lost=$((lost + 5 - ${replies:-0}))
	now="$(date +%s)"
	if [ "$now" -ge "$next" ]; then
		next=$((now + 60))
		rss="$(awk '/^VmRSS/ { print $2 }' "/proc/$pid/status")"
		threads="$(awk '/^Threads/ { print $2 }' "/proc/$pid/status")"
		cpu="$(awk '{ print $14 + $15 }' "/proc/$pid/stat")"
		files="$(find "/proc/$pid/fd" -type l | wc -l)"
		echo "time=$now rss=$rss threads=$threads files=$files cpu=$cpu good=$good bad=$bad lost=$lost"
	fi
	sleep "$PAUSE"
done
