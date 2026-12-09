#!/bin/sh
# =============================================================================================
#  HardenAudit for Linux - read-only security audit of a Linux host
#  (Ubuntu, Debian, RHEL / Rocky / Alma / CentOS / Fedora, SUSE, Alpine, Arch...)
#
#  Baseline : Lynis (CISOfy, GPLv3), run unmodified - like HardeningKitty on Windows
#  CIS view : built-in CIS-style checks, 7 sections, compliance per section
#  Extended : HardenAudit findings + inventory (accounts, sudo, SSH, ports and firewall, software,
#             updates, shares and permissions, logging / auditd / EDR / SIEM coverage)
#  Output   : HTML report (same template as the Windows version) + findings CSV + JSON,
#             written to HardenAudit_results in the folder the script is run from.
#
#  Usage    : sudo sh hardenaudit-linux.sh [options]          (root recommended; works without, reduced)
#    -o, --output DIR      results folder (default: <this folder>/HardenAudit_results)
#    -s, --stale-days N    inactivity threshold for accounts (default 45)
#    -p, --pseudonymize    replace host, domain and user names (mapping kept on site)
#    -q, --quick           skip the file system scan (world-writable, SUID, unowned files)
#        --no-lynis        do not run the Lynis baseline
#        --lynis-timeout N stop Lynis after N seconds (default 12000 = 3 h 20 min)
#        --assume-host     audit as a host even when a container is detected
#        --event-days N    window for the event coverage (default 7)
#        --emit-canary     write one test event (logger, auth.notice) to check SIEM collection
#        --no-open         do not try to open the report in a browser
#    -h, --help
#
#  The audit is read-only: it changes no configuration, installs nothing and does not refresh
#  package indexes. Lynis writes a temporary PID file (/var/run/lynis.pid) during its run.
# =============================================================================================
set -u
umask 077
LC_ALL=C; export LC_ALL
PATH_ORIG=${PATH:-}
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}; export PATH
VERSION="1.0.0"

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=""; STALE_DAYS=45; PSEUDO=0; QUICK=0; NO_LYNIS=0; EVENT_DAYS=7; EVENT_MAX=300000; CANARY=0; NO_OPEN=0; ASSUME_HOST=0
FS_TIMEOUT=300; LYNIS_TIMEOUT=12000   # seconds

usage() { sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }
while [ $# -gt 0 ]; do
    case "$1" in
        -o|--output) OUT=${2:-}; shift ;;
        -s|--stale-days) STALE_DAYS=${2:-45}; shift ;;
        -p|--pseudonymize) PSEUDO=1 ;;
        -q|--quick) QUICK=1 ;;
        --no-lynis) NO_LYNIS=1 ;;
        --lynis-timeout) LYNIS_TIMEOUT=${2:-}; shift ;;
        --assume-host) ASSUME_HOST=1 ;;
        --event-days) EVENT_DAYS=${2:-7}; shift ;;
        --emit-canary) CANARY=1 ;;
        --no-open) NO_OPEN=1 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
done
case "$STALE_DAYS" in ''|*[!0-9]*) echo "--stale-days needs a number" >&2; exit 2 ;; esac
case "$LYNIS_TIMEOUT" in ''|*[!0-9]*|0) echo "--lynis-timeout needs a number of seconds (> 0)" >&2; exit 2 ;; esac
case "$EVENT_DAYS" in ''|*[!0-9]*) echo "--event-days needs a number" >&2; exit 2 ;; esac

for _l in common collect extra baseline findings lynis report; do
    [ -r "$HERE/lib/$_l.sh" ] || { echo "Missing $HERE/lib/$_l.sh - keep the lib folder next to the script." >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$HERE/lib/$_l.sh"
done
[ -r "$HERE/assets/report-template-linux.html" ] || { echo "Missing assets/report-template-linux.html" >&2; exit 1; }
for _t in awk sed grep stat; do have "$_t" || { echo "Required command not found: $_t" >&2; exit 1; }; done

IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
AWK_STRFTIME=no; awk 'BEGIN { x=strftime("%Y", 0) }' >/dev/null 2>&1 && AWK_STRFTIME=yes
UID_MIN=$(awk '$1=="UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null); UID_MIN=${UID_MIN:-1000}

# ---------------------------------------------------------------- output folder
if [ -z "$OUT" ]; then
    OUT="$HERE/HardenAudit_results"
    if ! mkdir -p "$OUT" 2>/dev/null || ! ( : > "$OUT/.hardenaudit_write_test" ) 2>/dev/null; then
        _fb="${HOME:-/tmp}/HardenAudit_results"
        echo "Cannot write to $OUT; using $_fb instead." >&2
        OUT=$_fb
    fi
    rm -f "$OUT/.hardenaudit_write_test" 2>/dev/null
fi
mkdir -p "$OUT" 2>/dev/null || { echo "Cannot create the output folder $OUT" >&2; exit 1; }
OUT=$(cd "$OUT" && pwd)

W=$(mktemp -d 2>/dev/null || { _d="/tmp/hardenaudit.$$"; mkdir -m 700 "$_d" && echo "$_d"; })
[ -d "$W" ] || { echo "Cannot create a working folder" >&2; exit 1; }
trap 'rm -rf "$W"' EXIT
trap 'exit 130' INT TERM
: > "$W/errors.tsv"

GENERATED=$(date '+%Y-%m-%d %H:%M')
STAMP=$(date '+%Y%m%d-%H%M%S')

echo "================================================================================"
echo "  HardenAudit for Linux $VERSION - read-only security audit"
echo "================================================================================"
[ "$IS_ROOT" = 1 ] || echo "  WARNING: not running as root - several checks will be incomplete (use sudo)."

say "Detecting platform"; detect_platform
say "Host: $HOSTNAME_S - $OS_PRETTY - kernel $KERNEL - role: $ROLE"
say "Processes";             collect_procs; redact_procs
say "Installed software";    collect_packages
say "SSH server";            collect_ssh
say "Accounts and sudo";     collect_accounts
say "Network listeners and firewall"; collect_ports
say "Running processes";     collect_processes_view
say "Directory services (AD / LDAP)"; collect_directory
say "Password policy";       collect_pwpolicy
say "Applications, containers and web servers"; collect_apps; collect_sw_eol
say "Updates";               collect_updates
say "Time synchronisation";  collect_time
say "Shares";                collect_shares
say "File system scan";      collect_fsscan
say "Permissions";           collect_perms
say "Logging and detection"; collect_logging
say "Hardening";             collect_hardening

CANARY_TOKEN=""; CANARY_TIME=""
if [ "$CANARY" = 1 ]; then
    CANARY_TOKEN="HA-$(od -An -N6 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' | tr 'a-f' 'A-F')"
    CANARY_TIME=$(date '+%Y-%m-%d %H:%M:%S')
    if have logger && logger -p auth.notice -t HardenAudit "HardenAudit canary event $CANARY_TOKEN - SIEM collection test (audit)"; then
        say "Canary event written (auth.notice, tag HardenAudit): $CANARY_TOKEN"
    else err "Canary" "logger not available: canary event not written."; CANARY_TOKEN=""; fi
fi

say "CIS-style baseline checks"; run_baseline
run_lynis
say "Extended findings";     run_findings; run_findings_extra
build_kv

# ---------------------------------------------------------------- outputs
HOST_LABEL=$HOSTNAME_S; [ "$PSEUDO" = 1 ] && HOST_LABEL="HOST-01"
BASE="hardenaudit-linux_${HOST_LABEL}_${STAMP}"
say "Writing the report"
write_json "$W/data.json"
write_csv "$W/findings.csv"
if [ "$PSEUDO" = 1 ]; then
    build_mapping
    apply_mapping "$W/data.json"; apply_mapping "$W/findings.csv"
    MAPDIR="$OUT/_mapping_KEEP_ON_SITE"; mkdir -p "$MAPDIR"
    { printf 'Original;Pseudonym\n'; awk -F '\t' '{ print $1 ";" $2 }' "$W/map.tsv"; } > "$MAPDIR/mapping_${STAMP}.csv"
fi
HTML="$OUT/$BASE.html"; CSV="$OUT/${BASE}_findings.csv"; JSON="$OUT/${BASE}_data.json"
write_html "$W/data.json" "$HTML"
cp "$W/findings.csv" "$CSV"; cp "$W/data.json" "$JSON"
[ -s "$W/lynis-report.dat" ] && [ "$PSEUDO" != 1 ] && cp "$W/lynis-report.dat" "$OUT/${BASE}_lynis-report.dat"
# give the files back to the auditor when run through sudo (they stay private: mode 600)
if [ -n "${SUDO_USER:-}" ] && [ "$IS_ROOT" = 1 ]; then
    chown "$SUDO_USER" "$OUT" "$OUT/${BASE}"* 2>/dev/null
    [ -d "${MAPDIR:-}" ] && chown -R "$SUDO_USER" "$MAPDIR" 2>/dev/null
fi

# ---------------------------------------------------------------- summary
[ "${HA_DEBUG:-0}" = 1 ] && { rm -rf "$OUT/_debug_work"; cp -R "$W" "$OUT/_debug_work" 2>/dev/null; echo "  Debug: working files copied to $OUT/_debug_work (contains raw data, delete after use)"; }
_cnt() { awk -F '\t' -v s="$1" '$4==s' "$W/findings.tsv" | wc -l | tr -d ' '; }
_fail=$(awk -F '\t' '$7=="Failed"' "$W/hk.tsv" | wc -l | tr -d ' ')
echo ""
echo "================================================================================"
echo "  HardenAudit for Linux - analysis complete"
echo "================================================================================"
printf '  Host             : %s (%s)\n' "$HOST_LABEL" "$OS_PRETTY"
printf '  Extended findings: %s critical, %s high, %s medium, %s low\n' "$(_cnt Critical)" "$(_cnt High)" "$(_cnt Medium)" "$(_cnt Low)"
case "${OS_EOL_STATUS:-}" in
    eol)  printf '  END OF LIFE OS   : %s - vendor support ended on %s%s\n' "$OS_PRETTY" "$OS_EOL_DATE" "${OS_EXT:+ ($OS_EXT)}" ;;
    soon) printf '  OS support ends  : %s on %s (in %s days)\n' "$OS_PRETTY" "$OS_EOL_DATE" "$OS_EOL_LEFT" ;;
esac
_eolsw=$(awk -F '\t' '$5=="End of life" { printf "%s%s %s", (n++?", ":""), $1, $2 }' "$W/sweol.tsv" 2>/dev/null)
[ -n "$_eolsw" ] && printf '  End-of-life apps : %s\n' "$_eolsw"
if [ "$LYNIS_OK" = yes ]; then printf '  Lynis baseline   : %s / %s tests with a warning or suggestion, hardening index %s/100, score %s / 6\n' "$_fail" "$HK_TOTAL" "${LYNIS_INDEX:-?}" "${HK_SCORE:-n/a}"
else printf '  Lynis baseline   : not run (see Method & limits in the report)\n'; fi
printf '  CIS compliance   : %s %%\n' "${CIS_COMPLIANCE:-n/a}"
printf '  Results folder   : %s\n' "$OUT"
printf '  HTML report      : %s\n' "$(basename "$HTML")"
printf '  Findings CSV     : %s\n' "$(basename "$CSV")"
printf '  Data (JSON)      : %s\n' "$(basename "$JSON")"
[ "$PSEUDO" = 1 ] && printf '  Pseudonym mapping: %s  (keep on site, never send it with the report)\n' "_mapping_KEEP_ON_SITE"
_ne=$(awk 'NF' "$W/errors.tsv" | wc -l | tr -d ' '); [ "$_ne" -gt 0 ] && printf '  Collection notes : %s (see "Method & limits")\n' "$_ne"
echo "  CONFIDENTIAL: these files describe security weaknesses of the host."
echo "================================================================================"

if [ "$NO_OPEN" != 1 ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } && have xdg-open; then
    if [ -n "${SUDO_USER:-}" ] && [ "$IS_ROOT" = 1 ]; then
        sudo -u "$SUDO_USER" DISPLAY="${DISPLAY:-}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" XDG_RUNTIME_DIR="/run/user/$(id -u "$SUDO_USER")" xdg-open "$HTML" >/dev/null 2>&1 &
    elif [ "$IS_ROOT" != 1 ]; then xdg-open "$HTML" >/dev/null 2>&1 &
    fi
    echo "  Opening the report in the browser..."
else
    echo "  Open the HTML report in a browser (copy it with scp / WinSCP from a server)."
fi
exit 0
