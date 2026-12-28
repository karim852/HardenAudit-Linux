#!/bin/sh
# End-to-end test on a DISPOSABLE machine or container (used by CI): adds accounts, a sudo rule, a SGID
# file, log lines and two processes, runs the real audit with -p, then tests/check_seeded.py checks the outputs.
# It changes the machine: never run it on a host you care about.
#
#   sudo HA_DISPOSABLE=yes sh tests/seeded_run.sh OUT_DIR [audit options]
#   python3 tests/check_seeded.py OUT_DIR
set -u
[ "${HA_DISPOSABLE:-}" = yes ] || { echo "Refused: this test changes the machine. Set HA_DISPOSABLE=yes on a disposable one." >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")/.." && pwd); OUT=$1; shift
mkdir -p "$OUT"
SECRET="HaSeed-$$-S3cret"; echo "$SECRET" > "$OUT/secret.txt"
# accounts: "apps" is also a key name of the JSON, "aliceseed" is administrator through a custom group only
{ echo 'devopsseed:x:62001:aliceseed'; echo 'apps:x:62003:'; echo 'aliceseed:x:62002:'; } >> /etc/group
{ echo 'aliceseed:x:50002:62002::/home/aliceseed:/bin/sh'; echo 'apps:x:50003:62003::/home/apps:/bin/sh'; } >> /etc/passwd
[ -e /etc/shadow ] && { echo 'aliceseed:!:20000:0:99999:7:::'; echo 'apps:!:20000:0:99999:7:::'; } >> /etc/shadow
mkdir -p /home/aliceseed /home/apps; chown 50002:62002 /home/aliceseed; chown 50003:62003 /home/apps; chmod 700 /home/aliceseed /home/apps
[ -e /etc/sudoers ] || { echo 'root ALL=(ALL:ALL) ALL' > /etc/sudoers; chmod 440 /etc/sudoers; }
grep -q 'includedir /etc/sudoers.d' /etc/sudoers || echo '@includedir /etc/sudoers.d' >> /etc/sudoers
mkdir -p /etc/sudoers.d; echo '%devopsseed ALL=(ALL:ALL) ALL' > /etc/sudoers.d/haseed; chmod 440 /etc/sudoers.d/haseed
cp /bin/true /usr/local/bin/ha_sgid_seed 2>/dev/null || cp /bin/busybox /usr/local/bin/ha_sgid_seed; chmod 2755 /usr/local/bin/ha_sgid_seed
# a container image layer: its SUID programs are not those of the host
mkdir -p /var/lib/containerd/ha_seed_layer && cp /usr/local/bin/ha_sgid_seed /var/lib/containerd/ha_seed_layer/ha_layer_suid && chmod 4755 /var/lib/containerd/ha_seed_layer/ha_layer_suid
# more world-writable files than the scan list keeps, first in the scan: a SUID program must not be lost
mkdir -p /opt/ha_seed_ww && (cd /opt/ha_seed_ww && awk 'BEGIN { for (i=0;i<20500;i++) print "f" i }' | xargs touch && find . -type f -exec chmod 666 {} +)
# SSH guesses as OpenSSH 9.8+ logs them (read when there is no journal)
mkdir -p /var/log; _i=0; while [ $_i -lt 7 ]; do echo "Dec 23 10:00:0$_i srv sshd-session[90$_i]: Failed password for root from 203.0.113.77 port 4000 ssh2"; _i=$((_i + 1)); done >> /var/log/auth.log
command -v logger >/dev/null 2>&1 && logger -p auth.info -t sshd-session "Failed password for root from 203.0.113.77 port 4000 ssh2" 2>/dev/null
sh -c "sleep 900; : ssh -i /root/.ssh/id_ed25519 backup@10.0.0.5" & P1=$!
sh -c "sleep 900; : sshpass -p $SECRET ssh root@10.0.0.5; : curl -u admin:$SECRET https://10.0.0.5" & P2=$!
sleep 1
sh "$HERE/hardenaudit-linux.sh" -p --plain --no-open --assume-host -o "$OUT" "$@"; RC=$?
kill $P1 $P2 2>/dev/null
exit $RC
