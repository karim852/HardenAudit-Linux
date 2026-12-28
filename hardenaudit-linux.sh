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
#        --lynis-timeout N stop Lynis after N seconds (default 120000 = 33 h 20 min)
#        --assume-host     audit as a host even when a container is detected
#        --event-days N    window for the event coverage (default 7)
#        --emit-canary     write one test event (logger, auth.notice) to check SIEM collection
#        --no-open         do not try to open the report in a browser
#        --plain           plain console lines instead of the animated console (also automatic
#                          when the output is not a terminal, in CI, with NO_COLOR or HA_PLAIN=1)
#    -h, --help
#
#  The audit is read-only: it changes no configuration, installs nothing and does not refresh
#  package indexes. Lynis writes a temporary PID file (/var/run/lynis.pid) during its run.
# =============================================================================================
set -u
umask 077
HA_LOCALE="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"   # the auditor's locale, only to pick the console glyphs
LC_ALL=C; export LC_ALL
PATH_ORIG=${PATH:-}
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}; export PATH
VERSION="1.1.2"

unset CDPATH   # "cd" prints the folder when CDPATH is set
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=""; STALE_DAYS=45; PSEUDO=0; QUICK=0; NO_LYNIS=0; EVENT_DAYS=7; EVENT_MAX=300000; CANARY=0; NO_OPEN=0; ASSUME_HOST=0; PLAIN=0
FS_TIMEOUT=300; LYNIS_TIMEOUT=120000   # seconds

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }
# options that take a value: a clear message instead of "shift: can't shift that many"
needs_value() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "Option $1 needs a value (see --help)" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        -o|--output) needs_value "$@"; OUT=$2; shift ;;
        -s|--stale-days) needs_value "$@"; STALE_DAYS=$2; shift ;;
        -p|--pseudonymize) PSEUDO=1 ;;
        -q|--quick) QUICK=1 ;;
        --no-lynis) NO_LYNIS=1 ;;
        --lynis-timeout) needs_value "$@"; LYNIS_TIMEOUT=$2; shift ;;
        --assume-host) ASSUME_HOST=1 ;;
        --event-days) needs_value "$@"; EVENT_DAYS=$2; shift ;;
        --emit-canary) CANARY=1 ;;
        --no-open) NO_OPEN=1 ;;
        --plain) PLAIN=1 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
done
case "$STALE_DAYS" in ''|*[!0-9]*) echo "--stale-days needs a number" >&2; exit 2 ;; esac
case "$LYNIS_TIMEOUT" in *[!0-9]*) LYNIS_TIMEOUT="" ;; esac
case "$LYNIS_TIMEOUT" in *[1-9]*) ;; *) echo "--lynis-timeout needs a number of seconds (> 0)" >&2; exit 2 ;; esac
case "$EVENT_DAYS" in ''|*[!0-9]*) echo "--event-days needs a number" >&2; exit 2 ;; esac

for _l in common ui collect extra baseline findings lynis report; do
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
OUT_NEW=0
if [ -z "$OUT" ]; then
    [ -d "$HERE/HardenAudit_results" ] || OUT_NEW=1
    OUT="$HERE/HardenAudit_results"
    if ! mkdir -p "$OUT" 2>/dev/null || ! ( : > "$OUT/.hardenaudit_write_test" ) 2>/dev/null; then
        _fb="${HOME:-/tmp}/HardenAudit_results"
        echo "Cannot write to $OUT; using $_fb instead." >&2
        OUT=$_fb; OUT_NEW=0; [ -d "$OUT" ] || OUT_NEW=1
    fi
    rm -f "$OUT/.hardenaudit_write_test" 2>/dev/null
else
    [ -d "$OUT" ] || OUT_NEW=1
fi
mkdir -p "$OUT" 2>/dev/null || { echo "Cannot create the output folder $OUT" >&2; exit 1; }
OUT=$(cd "$OUT" && pwd)

W=$(mktemp -d 2>/dev/null || { _d="/tmp/hardenaudit.$$"; mkdir -m 700 "$_d" && echo "$_d"; })
[ -d "$W" ] || { echo "Cannot create a working folder" >&2; exit 1; }
trap 'ui_cleanup; rm -rf "$W"' EXIT
trap 'ui_cleanup; echo; echo "Interrupted: no report written." >&2; exit 130' INT TERM HUP
trap 'trap "" PIPE; exit 141' PIPE   # output piped to a command that stopped (| head): still clean up
: > "$W/errors.tsv"

GENERATED=$(date '+%Y-%m-%d %H:%M')
STAMP=$(date '+%Y%m%d-%H%M%S')

ui_init
ui_banner
if [ "$UI" = 1 ]; then
    ui_step "Detecting platform"; detect_platform; UI_ACTIVE=0; _ui_pause
    ui_info host "$HOSTNAME_S  $G_DOT  $ROLE" "$C_B"
    ui_info system "$OS_PRETTY  $G_DOT  kernel $KERNEL"
    if [ "$IS_ROOT" = 1 ]; then ui_info rights "root"; else ui_info rights "not root: several checks will be incomplete (use sudo)" "$C_WARN"; fi
    ui_info output "$OUT"
    ui_section collect
else
    [ "$IS_ROOT" = 1 ] || echo "  WARNING: not running as root - several checks will be incomplete (use sudo)."
    say "Detecting platform"; detect_platform
    say "Host: $HOSTNAME_S - $OS_PRETTY - kernel $KERNEL - role: $ROLE"
fi
ui_step "Processes";             collect_procs; redact_procs
ui_step "Installed software";    collect_packages;  ui_done ok "$(wc -l < "$W/pkgs.tsv" | tr -d ' ') packages"
ui_step "SSH server";            collect_ssh
ui_step "Accounts and sudo";     collect_accounts
ui_step "Network listeners and firewall"; collect_ports
ui_step "Running processes";     collect_processes_view
ui_step "Directory services (AD / LDAP)"; collect_directory
ui_step "Password policy";       collect_pwpolicy
ui_step "Applications, containers and web servers"; collect_apps; collect_sw_eol
ui_step "Updates";               collect_updates
ui_step "Time synchronisation";  collect_time
ui_step "Shares";                collect_shares
ui_step "File system scan";      collect_fsscan
if [ "$UI" = 1 ]; then
    if [ "$QUICK" = 1 ]; then ui_done warn "skipped (--quick)" "$C_D"; else ui_done ok "$(wc -l < "$W/fsscan.tsv" | tr -d ' ') entries to review"; fi
fi
ui_step "Permissions";           collect_perms
ui_step "Logging and detection"; collect_logging
ui_step "Hardening";             collect_hardening
ui_done

CANARY_TOKEN=""; CANARY_TIME=""
if [ "$CANARY" = 1 ]; then
    CANARY_TOKEN="HA-$(od -An -N6 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' | tr 'a-f' 'A-F')"
    CANARY_TIME=$(date '+%Y-%m-%d %H:%M:%S')
    if have logger && logger -p auth.notice -t HardenAudit "HardenAudit canary event $CANARY_TOKEN - SIEM collection test (audit)"; then
        if [ "$UI" = 1 ]; then ui_warn "Canary event written (auth.notice, tag HardenAudit): $CANARY_TOKEN"; else say "Canary event written (auth.notice, tag HardenAudit): $CANARY_TOKEN"; fi
    else err "Canary" "logger not available: canary event not written."; CANARY_TOKEN=""; fi
fi

ui_step "CIS-style baseline checks"; run_baseline
if [ "$UI" = 1 ]; then
    _cp=$(awk -F '\t' '$4=="Passed" { p++ } $4=="Failed" { f++ } END { if (p+f) printf "%.1f", p*100/(p+f) }' "$W/cis.tsv" | sed 's/\.0$//')
    ui_done ok "$(wc -l < "$W/cis.tsv" | tr -d ' ') checks  ${_cp:-n/a} % compliant"
fi
[ "$UI" = 1 ] && ui_step "Lynis baseline (unmodified)" "$W/lynis-console.txt"
run_lynis
if [ "$UI" = 1 ]; then
    if [ "$LYNIS_OK" = yes ]; then ui_done ok "$LYNIS_EXEC tests  index ${LYNIS_INDEX:-?}/100"
    elif [ "$NO_LYNIS" = 1 ]; then ui_done warn "not run (--no-lynis)" "$C_D"
    else ui_done fail "not run (see Method & limits)" "$C_HIGH"; fi
fi
ui_step "Extended findings";     run_findings; run_findings_extra
if [ "$UI" = 1 ]; then
    ui_done ok "$(wc -l < "$W/findings.tsv" | tr -d ' ') checks"
    ui_section analyse
    ui_categories
fi
build_kv

# A full disk must not end as a report with silent gaps
give_up() {  # give_up MESSAGE
    [ "$UI" = 1 ] && [ "$UI_ACTIVE" = 1 ] && ui_done fail "not written" "$C_HIGH"
    echo "ERROR: $1" >&2; exit 1
}
{ head -c 262144 /dev/zero > "$W/space_test"; } 2>/dev/null || give_up "no space left in the working folder ($W): the results would be incomplete. Free some space or set TMPDIR to another folder, then run the audit again. No report written."
rm -f "$W/space_test"

# ---------------------------------------------------------------- outputs
HOST_LABEL=$HOSTNAME_S; [ "$PSEUDO" = 1 ] && HOST_LABEL="HOST-01"
BASE="hardenaudit-linux_${HOST_LABEL}_${STAMP}"
ui_step "Writing the report"
[ "$PSEUDO" = 1 ] && { build_mapping; MAPF="$W/map.tsv"; }
write_json "$W/data.json"
write_csv "$W/findings.csv"
if [ "$PSEUDO" = 1 ]; then
    MAPDIR="$OUT/_mapping_KEEP_ON_SITE"; mkdir -p "$MAPDIR"
    { printf 'Original;Pseudonym\n'; awk -F '\t' '{ print $1 ";" $2 }' "$W/map.tsv"; } > "$MAPDIR/mapping_${STAMP}.csv"
fi
HTML="$OUT/$BASE.html"; CSV="$OUT/${BASE}_findings.csv"; JSON="$OUT/${BASE}_data.json"
{ write_html "$W/data.json" "$HTML" && [ "$(tail -n 1 "$HTML")" = "</html>" ] && cp "$W/findings.csv" "$CSV" && cp "$W/data.json" "$JSON"; } 2>/dev/null ||
    { rm -f "$HTML" "$CSV" "$JSON"; give_up "cannot write the report to $OUT (disk full or read-only?). Use -o to choose another folder. No report written."; }
[ -s "$W/lynis-report.dat" ] && [ "$PSEUDO" != 1 ] && cp "$W/lynis-report.dat" "$OUT/${BASE}_lynis-report.dat"
# give the files back to the auditor when run through sudo (they stay private: mode 600)
# The results folder itself is given back only when this run created it: never chown a folder
# that already existed (-o /tmp, -o /var/www...).
if [ -n "${SUDO_USER:-}" ] && [ "$IS_ROOT" = 1 ]; then
    [ "$OUT_NEW" = 1 ] && chown "$SUDO_USER" "$OUT" 2>/dev/null
    chown "$SUDO_USER" "$OUT/${BASE}"* 2>/dev/null
    [ -d "${MAPDIR:-}" ] && chown -R "$SUDO_USER" "$MAPDIR" 2>/dev/null
fi

# ---------------------------------------------------------------- open the report
# Opens the HTML report in the auditor's browser when there is a desktop. Under sudo, DISPLAY is
# usually removed by sudo itself: the desktop session of $SUDO_USER is found from its sockets and
# the browser runs as that user (never as root). WSL opens the Windows browser.
open_report() {
    [ "$NO_OPEN" = 1 ] && return 1
    _rf=$1
    if grep -qi microsoft /proc/version 2>/dev/null; then
        if have wslview; then wslview "$_rf" >/dev/null 2>&1 & return 0; fi
        if have wslpath && have cmd.exe; then cmd.exe /c start "" "$(wslpath -w "$_rf")" >/dev/null 2>&1 & return 0; fi
    fi
    _op=""; for _o in xdg-open gio sensible-browser; do have "$_o" && { _op=$_o; break; }; done
    [ -n "$_op" ] || return 1
    [ "$_op" = gio ] && _op="gio open"
    if [ "$IS_ROOT" = 1 ]; then
        [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || return 1
        _uid=$(id -u "$SUDO_USER" 2>/dev/null) || return 1
        _rt="/run/user/$_uid"; _dp=${DISPLAY:-}; _wl=${WAYLAND_DISPLAY:-}
        [ -z "$_wl" ] && [ -S "$_rt/wayland-0" ] && _wl=wayland-0
        [ -z "$_dp" ] && [ -S /tmp/.X11-unix/X0 ] && _dp=:0
        [ -n "$_dp$_wl" ] || return 1
        # shellcheck disable=SC2086
        sudo -u "$SUDO_USER" env DISPLAY="$_dp" WAYLAND_DISPLAY="$_wl" XDG_RUNTIME_DIR="$_rt" DBUS_SESSION_BUS_ADDRESS="unix:path=$_rt/bus" $_op "$_rf" >/dev/null 2>&1 &
        return 0
    fi
    [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || return 1
    # shellcheck disable=SC2086
    $_op "$_rf" >/dev/null 2>&1 &
    return 0
}

# ---------------------------------------------------------------- summary
[ "${HA_DEBUG:-0}" = 1 ] && { rm -rf "$OUT/_debug_work"; cp -R "$W" "$OUT/_debug_work" 2>/dev/null; echo "  Debug: working files copied to $OUT/_debug_work (contains raw data, delete after use)"; }
_cnt() { awk -F '\t' -v s="$1" '$4==s' "$W/findings.tsv" | wc -l | tr -d ' '; }
_fail=$(awk -F '\t' '$7=="Failed"' "$W/hk.tsv" | wc -l | tr -d ' ')
if [ "$UI" = 1 ]; then
    ui_done ok "HTML, CSV, JSON  $(( $(wc -c < "$HTML") / 1024 )) KB"
    case "${OS_EOL_STATUS:-}" in
        eol)  ui_warn "END OF LIFE OS: $OS_PRETTY - vendor support ended on $OS_EOL_DATE${OS_EXT:+ ($OS_EXT)}" ;;
        soon) ui_warn "OS support ends on $OS_EOL_DATE (in $OS_EOL_LEFT days)" ;;
    esac
    _eolsw=$(awk -F '\t' '$5=="End of life" { printf "%s%s %s", (n++?", ":""), $1, $2 }' "$W/sweol.tsv" 2>/dev/null)
    [ -n "$_eolsw" ] && ui_warn "End-of-life software: $_eolsw"
    _ne=$(awk 'NF' "$W/errors.tsv" | wc -l | tr -d ' ')
    ui_section result; echo
    if [ "$LYNIS_OK" = yes ]; then ui_gauge lynis "${LYNIS_INDEX:-0}" 100 "/ 100" "hardening index"
    else printf '  %s%-9s%snot run (see Method & limits)\n' "$C_D" lynis "$C_R"; fi
    [ -n "${CIS_COMPLIANCE:-}" ] && ui_gauge cis "$CIS_COMPLIANCE" 100 "%" "compliant"
    ui_severity_strip "$(_cnt Critical)" "$(_cnt High)" "$(_cnt Medium)" "$(_cnt Low)" "$(_cnt Passed)" "$(_cnt Info)"
    echo
    ui_info folder "$OUT"
    printf '  %s%-9s%s%s%s%s\n' "$C_D" report "$C_R" "$C_A" "$(basename "$HTML")" "$C_R"
    printf '  %s%-9s%s%s\n' "$C_D" csv "$C_R" "$(basename "$CSV")"
    printf '  %s%-9s%s%s\n' "$C_D" json "$C_R" "$(basename "$JSON")"
    [ "$PSEUDO" = 1 ] && printf '  %s%-9s%s%s_mapping_KEEP_ON_SITE  %s%s\n' "$C_D" mapping "$C_R" "$C_WARN" "$([ "$UI_COLS" -ge 80 ] && echo 'keep on site, never send it with the report' || echo '(never send it)')" "$C_R"
    [ "$_ne" -gt 0 ] && printf '  %s%-9s%s%s (see "Method & limits")\n' "$C_D" notes "$C_R" "$_ne"
    printf '\n  %s%s CONFIDENTIAL%s %s%s these files describe security weaknesses of the host%s\n\n' "$C_WARN" "$G_WARN" "$C_R" "$C_D" "$G_DOT" "$C_R"
    if open_report "$HTML"; then
        printf '  %s%s%s Opening the report in the browser...%s\n' "$C_A" "$G_DONE" "$C_D" "$C_R"
    else
        printf '  %sOpen the HTML report in a browser (copy it with scp / WinSCP from a server).%s\n' "$C_D" "$C_R"
    fi
    exit 0
fi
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

if open_report "$HTML"; then
    echo "  Opening the report in the browser..."
else
    echo "  Open the HTML report in a browser (copy it with scp / WinSCP from a server)."
fi
exit 0
