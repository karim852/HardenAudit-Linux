# shellcheck shell=sh
# HardenAudit for Linux - extended findings (HA-xxxx), same audit format as the Windows version:
# finding (result), expected, risk, severity, recommendation, reference, expected evidence.

# finding ID CATEGORY NAME SEVERITY RESULT RECOMMENDED RISK RECOMMENDATION REFERENCE EVIDENCE [DETAILS]
finding() {
    case "$4" in Passed) _tr=Passed ;; Info) _tr=Info ;; *) _tr=Failed ;; esac
    rec "$W/findings.tsv" "$1" "$2" "$3" "$4" "$_tr" "$5" "$6" "$7" "$8" "$9" "${10}" "${11:-}"
}
joinl() { head -n "${1:-6}" | awk -v m="${1:-6}" 'NF { o=o (o?"; ":"") $0; n++ } END { print o }'; }

eol_info() {  # prints "YYYY-MM-DD;label" for the OS release, empty when unknown
    _v=$OS_VER
    case "$OS_ID" in
        ubuntu) case "$_v" in 12.04) echo "2017-04-28;standard support";; 14.04) echo "2019-04-25;standard support";; 16.04) echo "2021-04-30;standard support";; 18.04) echo "2023-05-31;standard support";; 20.04) echo "2025-05-31;standard support";;
                22.04) echo "2027-06-01;standard support";; 24.04) echo "2029-05-31;standard support";; 26.04) echo "2031-05-29;standard support";;
                12.10) echo "2014-05-16;interim release support";; 13.04) echo "2014-01-27;interim release support";; 13.10) echo "2014-07-17;interim release support";; 14.10) echo "2015-07-23;interim release support";; 15.04) echo "2016-02-04;interim release support";;
                15.10) echo "2016-07-28;interim release support";; 16.10) echo "2017-07-20;interim release support";; 17.04) echo "2018-01-13;interim release support";; 17.10) echo "2018-07-19;interim release support";; 18.10) echo "2019-07-18;interim release support";;
                19.04) echo "2020-01-23;interim release support";; 19.10) echo "2020-07-17;interim release support";; 20.10) echo "2021-07-22;interim release support";; 21.04) echo "2022-01-20;interim release support";; 21.10) echo "2022-07-14;interim release support";;
                22.10) echo "2023-07-20;interim release support";; 23.04) echo "2024-01-25;interim release support";; 23.10) echo "2024-07-11;interim release support";; 24.10) echo "2025-07-10;interim release support";; 25.04) echo "2026-01-15;interim release support";;
                25.10) echo "2026-07-09;interim release support";; 26.10) echo "2027-07-15;interim release support";; esac ;;
        debian|raspbian) case "${_v%%.*}" in 6) echo "2016-02-29;LTS";; 7) echo "2018-05-31;LTS";; 8) echo "2020-06-30;LTS";; 9) echo "2022-06-30;LTS";; 10) echo "2024-06-30;LTS";; 11) echo "2026-08-31;LTS";; 12) echo "2028-06-30;LTS";; 13) echo "2030-06-30;LTS";; esac ;;
        rhel|rocky|almalinux|circle) case "${_v%%.*}" in 5) echo "2017-03-31;maintenance support";; 6) echo "2020-11-30;maintenance support";; 7) echo "2024-06-30;maintenance support";; 8) echo "2029-05-31;maintenance support";; 9) echo "2032-05-31;maintenance support";; 10) echo "2035-05-31;maintenance support";; esac ;;
        ol) case "${_v%%.*}" in 6) echo "2021-03-31;Premier Support";; 7) echo "2024-12-31;Premier Support";; 8) echo "2029-07-31;Premier Support";; 9) echo "2032-06-30;Premier Support";; 10) echo "2035-06-30;Premier Support";; esac ;;
        eurolinux) case "${_v%%.*}" in 6) echo "2020-12-31;support";; 7) echo "2024-07-31;support";; 8|9) echo "2024-11-03;support (distribution discontinued)";; esac ;;
        scientific) case "${_v%%.*}" in 6) echo "2020-11-30;support";; 7) echo "2024-06-30;support";; esac ;;
        centos) case "${_v%%.*}" in 5) echo "2017-03-31;support";; 6) echo "2020-11-30;support";; 7) echo "2024-06-30;support";; 8) case "$OS_NAME" in *Stream*) echo "2024-05-31;CentOS Stream support";; *) echo "2021-12-31;support";; esac ;; 9) echo "2027-05-31;CentOS Stream support";; 10) echo "2030-05-31;CentOS Stream support";; esac ;;
        alpine) _m=$(printf '%s' "$_v" | cut -d. -f1,2); case "$_m" in 3.0) echo "2016-05-01;security support";; 3.1) echo "2016-11-01;security support";; 3.2) echo "2017-05-01;security support";; 3.3) echo "2017-11-01;security support";; 3.4) echo "2018-05-01;security support";; 3.5) echo "2018-11-01;security support";;
                3.6) echo "2019-05-01;security support";; 3.7) echo "2019-11-01;security support";; 3.8) echo "2020-05-01;security support";; 3.9) echo "2020-11-01;security support";; 3.10) echo "2021-05-01;security support";; 3.11) echo "2021-11-01;security support";; 3.12) echo "2022-05-01;security support";; 3.13) echo "2022-11-01;security support";;
                3.14) echo "2023-05-01;security support";; 3.15) echo "2023-11-01;security support";; 3.16) echo "2024-05-23;security support";; 3.17) echo "2024-11-22;security support";;
                3.18) echo "2025-05-09;security support";; 3.19) echo "2025-11-01;security support";; 3.20) echo "2026-04-01;security support";; 3.21) echo "2026-11-01;security support";; 3.22) echo "2027-05-01;security support";; 3.23) echo "2027-11-01;security support";; 3.24) echo "2028-06-01;security support";; 3.25) echo "2028-11-01;security support";; esac ;;
        fedora) case "$_v" in 28) echo "2019-05-28;support";; 29) echo "2019-11-26;support";; 30) echo "2020-05-26;support";; 31) echo "2020-11-24;support";; 32) echo "2021-05-25;support";; 33) echo "2021-11-30;support";; 34) echo "2022-06-07;support";; 35) echo "2022-12-13;support";; 36) echo "2023-05-16;support";; 37) echo "2023-12-05;support";;
                38) echo "2024-05-21;support";; 39) echo "2024-11-26;support";; 40) echo "2025-05-13;support";; 41) echo "2025-12-15;support";; 42) echo "2026-05-27;support";; 43) echo "2026-12-02;support";; 44) echo "2027-06-02;support";; 45) echo "2027-12-08;support (date approximate)";; esac ;;
        opensuse-leap) case "$_v" in 42.1) echo "2017-05-17;support";; 42.2) echo "2018-01-26;support";; 42.3) echo "2019-07-01;support";; 15.0) echo "2019-12-03;support";; 15.1) echo "2021-02-02;support";; 15.2) echo "2022-01-04;support";; 15.3) echo "2022-12-31;support";;
                15.4) echo "2023-12-07;support";; 15.5) echo "2024-12-31;support";; 15.6) echo "2026-04-30;support";; 16.0) echo "2027-10-31;support (date approximate)";; 16.1) echo "2028-11-30;support (date approximate)";; esac ;;
        sles|sled|sles_sap) case "$_v" in 11.0|11) echo "2010-12-31;general support";; 11.1) echo "2012-08-31;general support";; 11.2) echo "2014-01-31;general support";; 11.3) echo "2016-01-31;general support";; 11.4) echo "2019-03-31;general support";;
                12|12.0) echo "2016-06-30;general support";; 12.1) echo "2017-05-31;general support";; 12.2) echo "2018-03-31;general support";; 12.3) echo "2019-06-30;general support";; 12.4) echo "2020-06-30;general support";; 12.5) echo "2024-10-31;general support";;
                15|15.0) echo "2019-12-31;general support";; 15.1) echo "2021-01-31;general support";; 15.2) echo "2021-12-31;general support";; 15.3) echo "2022-12-31;general support";; 15.4) echo "2023-12-31;general support";; 15.5) echo "2024-12-31;general support";; 15.6) echo "2025-12-31;general support";; 15.7) echo "2031-07-31;general support";;
                16.0) echo "2027-11-30;general support";; 16.1) echo "2028-11-30;general support";; esac ;;
        linuxmint) case "$OS_NAME" in LMDE*) case "${_v%%.*}" in 4) echo "2022-08-01;support";; 5) echo "2024-07-01;support";; 6) echo "2026-01-01;support";; esac ;;
                *) case "${_v%%.*}" in 18) echo "2021-04-30;support";; 19) echo "2023-04-30;support";; 20) echo "2025-04-30;support";; 21) echo "2027-04-30;support";; 22) echo "2029-04-30;support";; 27) echo "2031-04-30;support";; esac ;; esac ;;
        amzn) case "$_v" in 201[0-8].*) echo "2023-12-31;support";; 2) echo "2026-06-30;support";; 2023) echo "2029-06-30;support";; esac ;;
    esac
}

run_findings() {
    : > "$W/findings.tsv"
    ACC=Accounts
    # ------------------------------------------------------------ accounts
    _adm=$(awk -F '\t' '{ print $1 " (" $3 ")" }' "$W/admins.tsv"); _an=$(awk 'NF' "$W/admins.tsv" | wc -l | tr -d ' ')
    _sev=Passed; [ "$_an" -gt 3 ] && _sev=Medium; [ "$_an" -gt 6 ] && _sev=High
    finding HA-1001 $ACC "Accounts with administrative rights (root, sudo / wheel, sudoers rules)" $_sev "$_an account(s): $(printf '%s\n' "$_adm" | joinl 12)" \
        "At most 3: root (console / break-glass) and named administrators" \
        "Every administrator widens the attack surface: one compromised account gives full control of the host." \
        "Remove unneeded members of sudo / wheel, prefer group-based sudo rules limited to the needed commands, review the list quarterly." \
        "ISO 27002:2022 5.15, 5.18, 8.2; CIS Controls v8 5.4, 6.8" "getent group sudo wheel; sudo -l -U <user>; signed access review."
    _u0=$(awk -F: '$3==0 && $1!="root" { print $1 }' /etc/passwd | joinl)
    if [ -n "$_u0" ]; then _sev=Critical; _r="Other UID 0 account(s): $_u0"; else _sev=Passed; _r="Only root has UID 0"; fi
    finding HA-1002 $ACC "Accounts with UID 0 other than root" $_sev "$_r" "root is the only UID 0 account" \
        "A second UID 0 account is a full superuser that escapes sudo logging; it is a classic backdoor." \
        "Remove the extra UID 0 account or give it a normal UID, then investigate how it was created." \
        "ISO 27002:2022 8.2, 8.16; CIS Controls v8 5.4" "awk -F: '\$3==0' /etc/passwd after remediation."
    # stale accounts: interactive, usable (not locked), inactive > STALE days (or never logged on with password older than STALE days)
    if [ -n "$LASTLOG_SRC" ]; then
        _st=$(awk -F '\t' -v s="$STALE_DAYS" '$6=="yes" && ($8!="yes" || $16>0) && $1!="root" && ($11!="" ? $11>s : ($13!="" && $13>s)) { print $1 " (" ($10!="" ? $11 " days" : "never logged on") ")" }' "$W/accounts.tsv")
        _sn=$(printf '%s' "$_st" | awk 'NF' | wc -l | tr -d ' ')
        if [ "$_sn" -gt 0 ]; then _sev=High; _r="$_sn account(s): $(printf '%s\n' "$_st" | joinl 10)"; else _sev=Passed; _r="No usable account inactive for more than $STALE_DAYS days"; fi
    else _sev=Info; _r="No last-logon source available: inactivity not assessed"; fi
    finding HA-1003 $ACC "Usable accounts inactive for more than $STALE_DAYS days" $_sev "$_r" "Accounts inactive for more than $STALE_DAYS days are locked or removed" \
        "Dormant accounts are not watched by their owner; their compromise or misuse goes unnoticed." \
        "Lock dormant accounts (usermod -L / passwd -l, expire them with chage -E 0), delete them after a retention period; review access periodically." \
        "ISO 27002:2022 5.15, 5.18, 8.2; CIS Controls v8 5.3" "lastlog / lastlog2 output after remediation; access review signed by the owner."
    if [ "$SHADOW_OK" = 1 ]; then
        _ne=$(awk -F '\t' '$6=="yes" && $8=="no" && ($14=="" || $14>=99999) { print $1 }' "$W/accounts.tsv" | joinl 10)
        if [ -n "$_ne" ]; then _sev=Medium; _r="$_ne"; else _sev=Passed; _r="All usable interactive accounts have a maximum password age"; fi
    else _sev=Info; _r="/etc/shadow not readable (run as root)"; fi
    finding HA-1004 $ACC "Interactive accounts whose password never expires" $_sev "$_r" "Maximum password age set (or key-only / MFA accounts with password locked)" \
        "A password that never changes stays valid indefinitely once leaked, guessed or cracked." \
        "Set PASS_MAX_DAYS in /etc/login.defs and apply it with chage -M to existing accounts, or lock the password of key-only accounts (passwd -l)." \
        "ISO 27002:2022 5.17, 8.5; CIS Controls v8 5.2" "chage -l <user> for each interactive account."
    if [ "$SHADOW_OK" = 1 ]; then
        _ep=$(awk -F: '$2=="" { print $1 }' /etc/shadow | joinl 10); _ep2=$(awk -F: '$2=="" { print $1 }' /etc/passwd | joinl 5)
        _e="$_ep${_ep2:+ ${_ep:+; }(passwd) $_ep2}"
        if [ -n "$_e" ]; then _sev=Critical; _r="$_e"; else _sev=Passed; _r="No account with an empty password"; fi
    else _sev=Info; _r="/etc/shadow not readable (run as root)"; fi
    finding HA-1005 $ACC "Accounts with an empty password" $_sev "$_r" "No account can log on without a password" \
        "Anyone can log on (console, su, sometimes SSH) as this account without any secret." \
        "Lock the account (passwd -l) or set a strong password; check PermitEmptyPasswords no in sshd." \
        "ISO 27002:2022 5.17, 8.5; CIS Controls v8 5.2" "awk -F: '\$2==\"\"' /etc/shadow returns nothing."
    if [ "$SUDOERS_OK" = 1 ]; then
        _np=$(awk -F '\t' '$4=="yes" { print $2 " (" $1 ")" }' "$W/sudoers.tsv" | awk '!s[$0]++' | joinl 10)
        if [ -n "$_np" ]; then _sev=Medium; _r="$_np"; else _sev=Passed; _r="No NOPASSWD rule"; fi
    else _sev=Info; _r="sudoers not readable (run as root)"; fi
    finding HA-1006 $ACC "sudo rules that do not require a password (NOPASSWD)" $_sev "$_r" "Interactive users re-authenticate for sudo; NOPASSWD only for documented automation accounts with restricted commands" \
        "Any process running as that user (malware, a hijacked session) becomes root without knowing a secret." \
        "Remove NOPASSWD from user rules; for automation, restrict NOPASSWD to the exact commands and to non-interactive service accounts." \
        "ISO 27002:2022 8.2, 8.18; CIS Controls v8 5.4" "sudo -l -U <user>; content of /etc/sudoers.d."
    _sy=$(awk -F '\t' '$17=="yes" && $6=="yes" && $7=="Set" && $1!="sync" { print $1 " (" $4 ")" }' "$W/accounts.tsv" | joinl 10)
    if [ -n "$_sy" ]; then _sev=Medium; _r="$_sy"; else _sev=Passed; _r="No system account with a shell and a password"; fi
    finding HA-1007 $ACC "System accounts with a login shell and a password" $_sev "$_r" "System accounts (UID below ${UID_MIN:-1000}) use nologin and have no password" \
        "Service accounts are rarely monitored; a usable shell and password make them a discreet entry point." \
        "Set the shell to /usr/sbin/nologin (usermod -s) and lock the password (passwd -l) of system accounts." \
        "ISO 27002:2022 5.18, 8.2; CIS Controls v8 4.7, 5.4" "getent passwd output; passwd -S <account>."
    if [ "$SHADOW_OK" = 1 ]; then
        _old=$(awk -F '\t' '$6=="yes" && $8=="no" && $13!="" && $13>365 { print $1 " (" $13 " days)" }' "$W/accounts.tsv" | joinl 10)
        if [ -n "$_old" ]; then _sev=Low; _r="$_old"; else _sev=Passed; _r="No usable password older than 365 days"; fi
    else _sev=Info; _r="/etc/shadow not readable (run as root)"; fi
    finding HA-1008 $ACC "Passwords older than 365 days" $_sev "$_r" "Passwords changed at least yearly (or after any suspected exposure)" \
        "Old passwords have had more time to be reused elsewhere, leaked or cracked." \
        "Rotate the passwords; for technical accounts prefer keys or a vault with rotation." \
        "ISO 27002:2022 5.17; CIS Controls v8 5.2" "chage -l <user>."
    _kw=$(awk -F '\t' '$6!="" { print $1 ": " $2 " (" $6 ")" }' "$W/sshkeys.tsv" | joinl 8)
    _rk=$(awk -F '\t' '$1=="root" { s+=$3 } END { print s+0 }' "$W/sshkeys.tsv")
    _prl=$(sshget permitrootlogin)
    if [ -n "$_kw" ]; then _sev=High; _r="Insecure authorized_keys: $_kw"
    elif [ "$_rk" -gt 0 ] && [ "$_prl" != no ]; then _sev=Medium; _r="root has $_rk authorized key(s) and PermitRootLogin is ${_prl:-default}"
    else _sev=Passed; _r="$(awk -F '\t' '{ s+=$3; u[$1]=1 } END { n=0; for (k in u) n++; print s+0 " key(s) for " n " account(s), permissions OK" }' "$W/sshkeys.tsv")"; fi
    finding HA-1009 "Remote access (SSH)" "SSH authorized keys (inventory and permissions)" $_sev "$_r" "authorized_keys owned by the account, not writable by others; no direct root key access" \
        "A writable authorized_keys file lets another user add a key and log on as that account; root keys bypass individual accountability." \
        "Fix ownership and permissions (chmod 600, chown <user>), remove keys of former users, log on as a named user and use sudo." \
        "ISO 27002:2022 5.17, 8.5; CIS Controls v8 5.4, 6.5" "Inventory of authorized_keys with owners; ls -l of each file."

    # ------------------------------------------------------------ SSH server
    if [ "$SSH_PRESENT" = 1 ]; then
        case "$_prl" in no) _sev=Passed ;; yes) _sev=High ;; *) _sev=Medium ;; esac
        finding HA-1101 "Remote access (SSH)" "Direct root logon over SSH" $_sev "PermitRootLogin ${_prl:-(not set)}" "PermitRootLogin no" \
            "Direct root logon removes individual accountability and exposes the most powerful account to password guessing." \
            "Set PermitRootLogin no, log on with named accounts and elevate with sudo." "ISO 27002:2022 8.2, 8.5; CIS Controls v8 5.4" "sshd -T | grep permitrootlogin"
        _pa=$(sshget passwordauthentication); _kb=$(sshget kbdinteractiveauthentication)
        _lock=$(awk -F '\t' '$2=="5.52" { print $4 }' "$W/cis.tsv")
        if [ "$_pa" = no ]; then _sev=Passed; _r="PasswordAuthentication no"
        elif [ "$_lock" = Passed ]; then _sev=Low; _r="PasswordAuthentication ${_pa:-yes}, account lockout configured"
        else _sev=Medium; _r="PasswordAuthentication ${_pa:-yes}, no account lockout"; fi
        _sshport=$(awk -F '\t' '$1=="TCP" && $3==22 && $4!="Loopback only"' "$W/ports.tsv" | wc -l | tr -d ' ')
        finding HA-1102 "Remote access (SSH)" "SSH password authentication" $_sev "$_r$([ "$_sshport" -gt 0 ] && echo '; SSH reachable on network interfaces')" "Key-based (or MFA) authentication; passwords disabled, or lockout in place" \
            "Password logons over SSH can be brute-forced or replayed with leaked credentials." \
            "Use SSH keys or certificates (and MFA for administrators), set PasswordAuthentication no, add fail2ban / pam_faillock." \
            "ISO 27002:2022 8.5; CIS Controls v8 6.3, 6.5" "sshd -T | grep -E 'passwordauthentication|kbdinteractive'"
        _weak=$(awk -F '\t' '($2=="5.27" || $2=="5.28" || $2=="5.29") && $4=="Failed" { print $3 ": " $6 }' "$W/cis.tsv" | joinl 3)
        if [ -n "$_weak" ]; then _sev=Medium; _r="$_weak"; else _sev=Passed; _r="Ciphers, MACs and key exchange algorithms are strong"; fi
        finding HA-1103 "Remote access (SSH)" "Weak SSH cryptographic algorithms" $_sev "$_r" "No CBC / 3DES / arcfour ciphers, no MD5 / SHA-1 MACs, no SHA-1 key exchange" \
            "Legacy algorithms allow downgrade or decryption attacks on SSH sessions." \
            "Restrict Ciphers, MACs and KexAlgorithms in sshd_config (or the system-wide crypto policy) to modern algorithms." \
            "ISO 27002:2022 8.24; CIS Controls v8 3.10" "sshd -T | grep -E '^(ciphers|macs|kexalgorithms)'; ssh-audit report."
    fi

    # ------------------------------------------------------------ network listeners
    NET="Network listeners"
    _uw=$(awk -F '\t' '$7 ~ /^\/(tmp|var\/tmp|dev\/shm|home|run\/user)\// { print $1 "/" $3 " " $7 }' "$W/ports.tsv" | joinl 8)
    if [ -n "$_uw" ]; then _sev=High; _r="$_uw"; else _sev=Passed; _r="No listener runs from a user-writable location"; fi
    finding HA-2001 "$NET" "Network listener running from a user-writable folder" $_sev "$_r" "Listening programs run from root-owned system folders (/usr, /opt)" \
        "A program in /tmp, /dev/shm or a home folder can be replaced by malware or is itself unmanaged software (reverse shell, tunnel, miner)." \
        "Identify the program and its owner; remove it or reinstall it in a protected folder under change management." \
        "ISO 27002:2022 8.19, 8.20; CIS Controls v8 2.5, 4.8" "Process path and package ownership (dpkg -S / rpm -qf) after remediation."
    _ct=$(awk -F '\t' '$4!="Loopback only" && (($1=="TCP" && ($3==21 || $3==23 || ($3>=512 && $3<=514) || ($3>=5900 && $3<=5910) || ($3>=6000 && $3<=6010))) || ($1=="UDP" && $3==69)) { print $1 "/" $3 " " $6 " (" $10 ")" }' "$W/ports.tsv" | joinl 8)
    # reachable = not blocked by the active host firewall
    if [ -z "$_ct" ]; then _sev=Passed; _r="No cleartext remote access service exposed"
    elif printf '%s' "$_ct" | tr ';' '\n' | grep -qv 'Blocked'; then _sev=High; _r="$_ct"
    else _sev=Medium; _r="$_ct (listening but blocked by the host firewall)"; fi
    finding HA-2002 "$NET" "Cleartext or legacy remote access exposed (Telnet, FTP, rsh, TFTP, VNC, X11)" $_sev "$_r" "Only encrypted remote access (SSH) on network interfaces" \
        "Credentials and sessions travel in clear text; these services are frequently weakly authenticated." \
        "Disable these services or bind them to loopback; use SSH / SFTP and SSH tunnels for VNC / X11." \
        "ISO 27002:2022 8.20, 8.21, 8.24; CIS Controls v8 4.8" "Listening ports after remediation (ss -tulpn) and firewall rules."
    _db=$(awk -F '\t' '$1=="TCP" && $4=="All interfaces" && ($3==3306 || $3==5432 || $3==6379 || $3==27017 || $3==9200 || $3==9300 || $3==11211 || $3==1433 || $3==5984 || $3==9042 || $3==8086 || $3==2379 || $3==5672 || $3==15672 || $3==9092) { print $3 " " $6 " (" $10 ")" }' "$W/ports.tsv" | joinl 8)
    _dbr=$(awk -F '\t' '$1=="TCP" && $4=="All interfaces" && $11=="true" && ($3==3306 || $3==5432 || $3==6379 || $3==27017 || $3==9200 || $3==9300 || $3==11211 || $3==1433 || $3==5984 || $3==9042 || $3==8086 || $3==2379 || $3==5672 || $3==15672 || $3==9092)' "$W/ports.tsv" | wc -l | tr -d ' ')
    if [ -z "$_db" ]; then _sev=Passed; _r="No database / cache / broker listening on all interfaces"; elif [ "$_dbr" -gt 0 ]; then _sev=High; _r="$_db"; else _sev=Medium; _r="$_db"; fi
    finding HA-2003 "$NET" "Databases, caches and message brokers listening on all interfaces" $_sev "$_r" "Bound to loopback or to the application network only, and filtered by the firewall" \
        "Redis, MongoDB, Elasticsearch, memcached and similar services are often deployed without authentication and are actively scanned on the Internet." \
        "Bind the service to 127.0.0.1 or the internal interface, enable authentication and TLS, restrict access in the host firewall." \
        "ISO 27002:2022 8.20, 8.22; CIS Controls v8 4.4, 12.2" "Service bind address in its configuration; firewall rules; scan from another network."
    _fs=$(awk -F '\t' '$4!="Loopback only" && (($1=="TCP" && ($3==111 || $3==2049 || $3==139 || $3==445 || $3==873)) || ($1=="UDP" && ($3==111 || $3==2049 || $3==137 || $3==138 || $3==161))) { print $1 "/" $3 " " $6 " (" $10 ")" }' "$W/ports.tsv" | joinl 8)
    if [ -z "$_fs" ]; then _sev=Passed; _r="No RPC / file sharing / SNMP service exposed"
    elif printf '%s' "$_fs" | tr ';' '\n' | grep -qv 'Blocked'; then _sev=Medium; _r="$_fs"
    else _sev=Low; _r="$_fs (listening but blocked by the host firewall)"; fi
    finding HA-2004 "$NET" "RPC, file sharing and SNMP services exposed (rpcbind, NFS, SMB, rsync, SNMP)" $_sev "$_r" "Exposed only when required, restricted by the firewall to authorised clients" \
        "These services disclose information (exports, shares, SNMP community data) and have a history of critical vulnerabilities." \
        "Disable unused services, restrict the others to the client subnets in the firewall, use SNMPv3 with authentication." \
        "ISO 27002:2022 8.20, 8.21; CIS Controls v8 4.4, 4.8" "Firewall rules and the list of authorised clients."
    _ex=$(awk -F '\t' '$4!="Loopback only" { print $1 "/" $3 " " ($6=="" ? "?" : $6) }' "$W/ports.tsv" | awk '!s[$0]++'); _exn=$(printf '%s' "$_ex" | awk 'NF' | wc -l | tr -d ' ')
    finding HA-2005 "$NET" "Services reachable from the network (inventory)" Info "$_exn listener(s) on network interfaces: $(printf '%s\n' "$_ex" | joinl 15)" "Each exposed service is known, required and filtered" \
        "Unknown listeners are an unmanaged attack surface." "Compare with the server's role and the authorised flows; disable or filter what is not required." \
        "ISO 27002:2022 8.20; CIS Controls v8 4.4, 12.2" "Validated list of flows; ss -tulpn output."
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: network filtering is done by the host / orchestrator"
    elif [ "$FW_ACTIVE" = yes ] && [ "$FW_DEFAULT_IN" = deny ]; then _sev=Passed; _r="$FW_PRODUCT active, inbound default deny"
    elif [ "$FW_ACTIVE" = yes ]; then _sev=Medium; _r="$FW_PRODUCT active, inbound default: $FW_DEFAULT_IN"
    elif [ "$IS_ROOT" = 1 ]; then _sev=High; _r="No active host firewall; $(awk -F '\t' '$4!="Loopback only"' "$W/ports.tsv" | wc -l | tr -d ' ') listener(s) reachable on network interfaces"
    else _sev=Info; _r="Firewall state not fully readable without root$( [ -n "$FW_PRODUCT" ] && echo ": $FW_PRODUCT")"; fi
    finding HA-2101 "Host firewall" "Host firewall active with a default-deny inbound policy" $_sev "$_r" "ufw / firewalld / nftables active, inbound default deny, explicit allow rules" \
        "Without a host firewall every listening service is reachable by any host that can route to the server, including after a lateral movement." \
        "Enable ufw (ufw default deny incoming; ufw allow <port>/<proto> from <subnet>) or firewalld / nftables with an explicit allow list." \
        "ISO 27002:2022 8.20, 8.22; CIS Controls v8 4.4, 4.5" "ufw status verbose / firewall-cmd --list-all / nft list ruleset."

    # ------------------------------------------------------------ software and lifecycle
    SW="Installed software"
    _eol=$(eol_info); _eold=${_eol%%;*}; _eoll=${_eol#*;}
    # paid / extended support configured (Ubuntu Pro ESM, Debian (E)LTS, RHEL ELS / EUS, SUSE LTSS)
    OS_EXT=""
    ls /etc/apt/sources.list.d/ 2>/dev/null | grep -qiE 'esm|ubuntu-pro' && OS_EXT="Ubuntu Pro ESM repositories configured"
    grep -rqsE 'deb\.freexian\.com|elts' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null && OS_EXT="Debian ELTS (Freexian) repository configured"
    grep -rqsiE '(^|[^a-z])els([^a-z]|$)|extended[ _-]?life|-eus-' /etc/yum.repos.d/ 2>/dev/null && OS_EXT="Extended support repository configured (ELS / EUS)"
    ls /etc/zypp/repos.d/ 2>/dev/null | grep -qi ltss && OS_EXT="SUSE LTSS repository configured"
    OS_EOL_STATUS=unknown; OS_EOL_DATE=$_eold; OS_EOL_LABEL=$_eoll; OS_EOL_LEFT=""
    case "$OS_ID" in kali|arch|opensuse-tumbleweed|gentoo|void|manjaro|cachyos|endeavouros) _roll=1 ;; *) _roll=0 ;; esac
    if [ -z "$_eol" ] && [ $_roll = 1 ]; then _sev=Info; _r="$OS_PRETTY: rolling release, no end-of-life date; supported as long as it is updated regularly (see HA-3002)"
    elif [ -z "$_eol" ]; then _sev=Info; _r="$OS_PRETTY: end-of-life date not in the built-in table; check it manually"
    else
        _ee=$(epoch_of "$_eold"); _left=$(( (${_ee:-0} - NOW_EPOCH) / 86400 )); OS_EOL_LEFT=$_left
        if [ "$_left" -lt 0 ]; then OS_EOL_STATUS=eol
            if [ -n "$OS_EXT" ]; then _sev=Medium; _r="$OS_PRETTY: end of $_eoll on $_eold ($(( -_left )) days ago); $OS_EXT - confirm the subscription is active"
            else _sev=High; _r="$OS_PRETTY: END OF LIFE - end of $_eoll on $_eold ($(( -_left )) days ago), no extended support repository found"; fi
        elif [ "$_left" -lt 180 ]; then OS_EOL_STATUS=soon; _sev=Medium; _r="$OS_PRETTY: end of $_eoll on $_eold (in $_left days)"
        else OS_EOL_STATUS=supported; _sev=Passed; _r="$OS_PRETTY: supported until $_eold ($_eoll)"; fi
    fi
    finding HA-3101 "$SW" "Operating system release supported by its vendor" $_sev "$_r" "A release that still receives security updates (or a paid extended support contract)" \
        "An unsupported release no longer receives security fixes: new vulnerabilities stay open permanently." \
        "Upgrade to a supported release, or document the extended support subscription (Ubuntu Pro ESM, RHEL ELS, Debian LTS / ELTS) and its end date." \
        "ISO 27002:2022 8.8, 5.37; CIS Controls v8 2.2" "/etc/os-release and the vendor lifecycle page; ESM / ELS subscription proof." \
        "End-of-life dates are a built-in table (vendor lifecycle pages); dates marked approximate must be confirmed."
    _xz=$(awk -F '\t' '($1 ~ /^(xz|xz-utils|xz-libs|liblzma5|liblzma)$/) && ($2 ~ /^([0-9]+:)?5\.6\.[01]([^0-9]|$)/) && ($2 !~ /really/) { print $1 " " $2 }' "$W/pkgs.tsv" | joinl 3)
    if [ -n "$_xz" ]; then _sev=Critical; _r="$_xz"; else _sev=Passed; _r="xz / liblzma is not 5.6.0 or 5.6.1"; fi
    finding HA-3102 "$SW" "Backdoored xz / liblzma 5.6.0 - 5.6.1 (CVE-2024-3094)" $_sev "$_r" "xz / liblzma other than 5.6.0 and 5.6.1" \
        "These upstream releases contain a backdoor that can allow remote code execution through sshd." \
        "Downgrade / upgrade xz to a fixed distribution build immediately and treat the host as potentially compromised (rotate SSH host keys and credentials)." \
        "ISO 27002:2022 8.8, 5.21; CIS Controls v8 7.4" "Package version after remediation; incident analysis."
    _py=$(awk -F '\t' '$1 ~ /^(python2|python2\.[0-9]+|python2-minimal|python27|python2-libs|python)$/ && ($1 != "python" || $2 ~ /^2\./) { print $1 " " $2 }' "$W/pkgs.tsv" | joinl 3)
    if [ -n "$_py" ]; then _sev=Medium; _r="$_py"; else _sev=Passed; _r="Python 2 not installed"; fi
    finding HA-3103 "$SW" "Python 2.x (end of life since January 2020)" $_sev "$_r" "Not installed" \
        "Python 2 no longer receives security fixes from upstream; scripts relying on it are usually unmaintained." \
        "Port the remaining scripts to Python 3 and remove the Python 2 packages." "ISO 27002:2022 8.8, 8.19; CIS Controls v8 2.2" "Package list after remediation."
    _leg=$(awk -F '\t' '$1 ~ /^(telnetd|telnet-server|inetutils-telnetd|rsh-server|rsh-redone-server|ypserv|nis|tftpd|tftpd-hpa|tftp-server|atftpd|xinetd|openbsd-inetd|talkd|rsh-client|rsh|telnet|talk|ypbind)$/ { print $1 }' "$W/pkgs.tsv" | joinl 10)
    _legs=$(awk -F '\t' '$1 ~ /^(telnetd|telnet-server|inetutils-telnetd|rsh-server|rsh-redone-server|ypserv|tftpd|tftpd-hpa|tftp-server|atftpd|xinetd|openbsd-inetd|talkd)$/' "$W/pkgs.tsv" | wc -l | tr -d ' ')
    if [ -z "$_leg" ]; then _sev=Passed; _r="None installed"; elif [ "$_legs" -gt 0 ]; then _sev=Medium; _r="$_leg"; else _sev=Low; _r="$_leg"; fi
    finding HA-3104 "$SW" "Legacy insecure network software installed (telnet, rsh, NIS, TFTP, inetd)" $_sev "$_r" "Not installed" \
        "These protocols send credentials in clear text and are commonly abused for lateral movement." \
        "Remove the packages; use SSH / SFTP instead." "ISO 27002:2022 8.19, 8.21; CIS Controls v8 2.5, 4.8" "Package list after remediation."
    _ssl=$(awk -F '\t' '$1 ~ /^(openssl|openssl-libs|openssl11|libssl1\.0\.0|libssl1\.0\.2|libssl1\.1|compat-openssl10|compat-openssl11)$/ && $2 ~ /^(1:)?1\.[01]/ { print $1 " " $2 }' "$W/pkgs.tsv" | joinl 4)
    if [ -n "$_ssl" ]; then _sev=Low; _r="$_ssl"; else _sev=Passed; _r="No OpenSSL 1.0 / 1.1 library"; fi
    finding HA-3105 "$SW" "OpenSSL 1.0 / 1.1 libraries (end of upstream support)" $_sev "$_r" "OpenSSL 3.x; 1.x only while the distribution still patches it" \
        "OpenSSL 1.1.1 reached upstream end of life in September 2023; only the distribution (or a paid contract) can still provide fixes." \
        "Check that the distribution still supports the package; migrate the applications that depend on it to OpenSSL 3." \
        "ISO 27002:2022 8.8, 8.24; CIS Controls v8 2.2" "Distribution security tracker for the package; list of dependent applications."
    _loc=$(ls -1 /opt 2>/dev/null | head -12 | tr '\n' ' '); _ul=$(ls -1 /usr/local/bin /usr/local/sbin 2>/dev/null | grep -vc ":$"); : $(find /usr/local/bin /usr/local/sbin -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')
    finding HA-3106 "$SW" "Software installed outside the package manager (/opt, /usr/local)" Info "/opt: ${_loc:-empty}; /usr/local/bin + sbin: $_ul file(s)" "Every manually installed product is inventoried and has an update owner" \
        "Software outside the package manager is not updated by the patch process and is often forgotten." \
        "Inventory these products, assign an owner and an update procedure, remove what is unused." \
        "ISO 27002:2022 5.9, 8.8; CIS Controls v8 2.1, 2.3" "Software inventory with owners and versions."

    # ------------------------------------------------------------ updates
    UP="Updates & lifecycle"
    if [ "$UPD_CHECK" != yes ]; then _sev=Info; _r="Pending updates could not be determined (see collection errors)"
    elif [ "$UPD_SEC_KNOWN" = yes ] && [ "${UPD_SECURITY:-0}" -gt 0 ]; then _sev=High; _r="$UPD_PENDING pending update(s), of which $UPD_SECURITY security update(s)"
    elif [ "${UPD_PENDING:-0}" -gt 0 ]; then _sev=Medium; _r="$UPD_PENDING pending update(s)$([ "$UPD_SEC_KNOWN" = yes ] && echo ', no security update' || echo ' (security classification not available for this package manager)')"
    else _sev=Passed; _r="No pending update"; fi
    [ -n "$UPD_INDEX_AGE" ] && [ "$UPD_INDEX_AGE" -gt 7 ] 2>/dev/null && _r="$_r; package index last refreshed $UPD_INDEX_AGE days ago (results may be incomplete)"
    finding HA-3001 "$UP" "Pending security and package updates" $_sev "$_r" "No pending security update older than the patch policy (e.g. 30 days, 7 days for critical)" \
        "Known vulnerabilities with public fixes remain exploitable on the host." \
        "Apply the updates through the patch process (apt / dnf / zypper upgrade), then reboot or restart the affected services." \
        "ISO 27002:2022 8.8; CIS Controls v8 7.3, 7.4" "Package manager output after patching; patch report from the management tool." \
        "Read from the local package index without refreshing it (read-only): run the audit after the usual index update for complete results."
    if [ -z "$UPD_LAST_DAYS" ]; then _sev=Info; _r="Date of the last update unknown"
    elif [ "$UPD_LAST_DAYS" -lt 0 ]; then _sev=Low; _r="Last package update dated $UPD_LAST, in the future: check the clock of the host"
    elif [ "$UPD_LAST_DAYS" -gt 90 ]; then _sev=High; _r="Last package update on $UPD_LAST ($UPD_LAST_DAYS days ago)"
    elif [ "$UPD_LAST_DAYS" -gt 35 ]; then _sev=Medium; _r="Last package update on $UPD_LAST ($UPD_LAST_DAYS days ago)"
    else _sev=Passed; _r="Last package update on $UPD_LAST ($UPD_LAST_DAYS days ago)"; fi
    finding HA-3002 "$UP" "Last package update" $_sev "$_r" "Packages updated at least monthly" \
        "A host that is not patched regularly accumulates known vulnerabilities." \
        "Schedule monthly patching (or automatic security updates) and monitor its result." \
        "ISO 27002:2022 8.8; CIS Controls v8 7.3" "Package manager history (apt history.log, dnf history)."
    if [ "$REBOOT_REQ" = yes ]; then _sev=Medium; _r="$REBOOT_WHY"; else _sev=Passed; _r="No pending reboot detected"; fi
    finding HA-3003 "$UP" "Reboot pending to activate installed updates" $_sev "$_r" "Running kernel and libraries match the installed versions" \
        "Updates of the kernel and core libraries are not effective until the reboot: the host stays vulnerable." \
        "Reboot in the next maintenance window (or use live patching) and check uname -r." "ISO 27002:2022 8.8; CIS Controls v8 7.3" "uname -r after reboot; needrestart / needs-restarting output."
    if [ "$AUTO_UPD_OK" = yes ]; then _sev=Passed; elif [ -n "$CONTAINER" ]; then _sev=Info; else _sev=Low; fi
    finding HA-3004 "$UP" "Automatic security updates" $_sev "$AUTO_UPD$([ -n "$CONTAINER" ] && echo ' (container: updated by rebuilding the image)')" "unattended-upgrades / dnf-automatic, or a central patch tool" \
        "Without automation, security fixes depend on a manual action that is easily postponed." \
        "Enable automatic security updates or document the central patch management tool that covers this host." "ISO 27002:2022 8.8; CIS Controls v8 7.3" "Configuration of the automatic update tool and its last run."
    TS="Time synchronization"
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: clock of the host"
    elif [ -z "$TIME_SVC" ]; then _sev=High; _r="No time synchronisation service running"
    elif [ "$TIME_SYNC" = yes ]; then _sev=Passed; _r="$TIME_SVC, synchronised; sources: ${TIME_SERVERS:-not found}"
    elif [ "$TIME_SYNC" = no ]; then _sev=Medium; _r="$TIME_SVC running but not synchronised; sources: ${TIME_SERVERS:-not found}"
    else _sev=Low; _r="$TIME_SVC running, synchronisation state unknown; sources: ${TIME_SERVERS:-not found}"; fi
    finding HA-3501 "$TS" "Clock synchronised with a reference time source" $_sev "$_r" "Synchronised with the internal / approved NTP servers" \
        "Wrong timestamps break log correlation, Kerberos authentication and certificate validation." \
        "Configure chrony / systemd-timesyncd with the approved NTP servers and monitor the synchronisation state." \
        "ISO 27002:2022 8.17; CIS Controls v8 8.4" "chronyc tracking / timedatectl show-timesync."

    # ------------------------------------------------------------ shares and permissions
    SH="Shares & permissions"
    _sw=$(awk -F '\t' '$3=="yes" && $4=="yes" { print $1 " (" $2 ")" }' "$W/smb.tsv" | joinl 6)
    _sg=$(awk -F '\t' '$4=="yes" && $3!="yes" { print $1 " (" $2 ")" }' "$W/smb.tsv" | joinl 6)
    if [ -n "$_sw" ]; then _sev=High; _r="Writable by guests: $_sw"; elif [ -n "$_sg" ]; then _sev=Medium; _r="Guest read access: $_sg"
    elif [ -s "$W/smb.tsv" ]; then _sev=Passed; _r="$(wc -l < "$W/smb.tsv" | tr -d ' ') share(s), no guest access"; else _sev=Passed; _r="No Samba share configured"; fi
    [ -n "$SMB_GLOBAL_GUEST" ] && [ "$SMB_GLOBAL_GUEST" != Never ] && _r="$_r; map to guest = $SMB_GLOBAL_GUEST"
    finding HA-4001 "$SH" "Samba shares accessible without authentication (guest)" $_sev "$_r" "Authenticated access only, write access for named groups" \
        "Anonymous access exposes data and, when writable, lets anyone plant or alter files (ransomware staging, malware distribution)." \
        "Set guest ok = no and map to guest = Never, restrict valid users / write list to groups." \
        "ISO 27002:2022 5.15, 8.3; CIS Controls v8 3.3" "testparm -s output after remediation."
    _nr=$(awk -F '\t' '$4 ~ /no_root_squash/ { print $1 " -> " $2 }' "$W/nfs.tsv" | joinl 6)
    _nw=$(awk -F '\t' '$4 ~ /any host|wildcard/ && $4 !~ /no_root_squash/ { print $1 " -> " $2 ($3 != "" ? " (" $3 ")" : "") }' "$W/nfs.tsv" | joinl 6)
    if [ -n "$_nr" ]; then _sev=High; _r="no_root_squash: $_nr${_nw:+; open: $_nw}"; elif [ -n "$_nw" ]; then _sev=Medium; _r="$_nw"
    elif [ -s "$W/nfs.tsv" ]; then _sev=Passed; _r="$(wc -l < "$W/nfs.tsv" | tr -d ' ') export(s), restricted"; else _sev=Passed; _r="No NFS export"; fi
    finding HA-4002 "$SH" "NFS exports open to any host or with no_root_squash" $_sev "$_r" "Exports limited to named clients, root_squash, read-only when possible" \
        "no_root_squash lets root on any client act as root on the export; wildcard exports are readable by every host on the network." \
        "List the authorised clients explicitly, remove no_root_squash, prefer ro and sec=krb5p." \
        "ISO 27002:2022 5.15, 8.3; CIS Controls v8 3.3" "/etc/exports after remediation; exportfs -v."
    if [ "$FS_SCANNED" = yes ]; then
        _ww=$(awk -F '\t' '$4 ~ /regular/ && $1 ~ /[2367]$/ && $5 ~ /^\/(etc|usr|bin|sbin|lib|lib64|opt|boot|srv|var\/(lib|www|spool|opt))\// { print $5 " (" $1 ")" }' "$W/fsscan.tsv")
        _wwn=$(printf '%s' "$_ww" | awk 'NF' | wc -l | tr -d ' ')
        if [ "$_wwn" -gt 0 ]; then _sev=High; _r="$_wwn file(s): $(printf '%s\n' "$_ww" | joinl 8)"; else _sev=Passed; _r="No world-writable file in system folders"; fi
    else _sev=Info; _r="File system scan skipped (--quick)"; fi
    finding HA-4003 "$SH" "World-writable files in system folders" $_sev "$_r" "No file writable by all users outside /tmp-like folders" \
        "Any local user or compromised service can modify these files; if they are configuration files or scripts run by root, this is a privilege escalation." \
        "Remove the write bit for others (chmod o-w) and find the process that created them." \
        "ISO 27002:2022 8.3, 8.9; CIS Controls v8 3.3" "find / -xdev -type f -perm -0002 after remediation."
    _we=$(awk -F '\t' '{ print $1 " - " $2 " (" $6 ")" }' "$W/wexec.tsv" | awk '!s[$0]++')
    _wen=$(printf '%s' "$_we" | awk 'NF' | wc -l | tr -d ' ')
    if [ "$_wen" -gt 0 ]; then _sev=High; _r="$_wen location(s): $(printf '%s\n' "$_we" | joinl 8)"; else _sev=Passed; _r="PATH folders, systemd units, cron and init scripts are protected"; fi
    finding HA-4004 "$SH" "Executable locations writable by non-root users (PATH, systemd units, cron, init scripts)" $_sev "$_r" "Owned by root, not writable by group or others" \
        "A non-root user who can modify a unit file, a cron script or a PATH folder can run code as root at the next execution." \
        "Give ownership to root and remove group / other write (chown root:root; chmod go-w); review the content of the modified files." \
        "ISO 27002:2022 8.2, 8.9; CIS Controls v8 3.3, 4.1" "ls -l of the listed paths after remediation."
    if [ "$FS_SCANNED" = yes ]; then
        _su=$(awk -F '\t' '$6=="no" || $5 ~ /not owned/ { print $1 " (" $2 ", " $5 ")" }' "$W/suid.tsv")
        _sn=$(printf '%s' "$_su" | awk 'NF' | wc -l | tr -d ' ')
        _nop=$(awk -F '\t' '$5 ~ /not owned/' "$W/suid.tsv" | wc -l | tr -d ' ')
        if [ "$_nop" -gt 0 ]; then _sev=High; elif [ "$_sn" -gt 0 ]; then _sev=Medium; else _sev=Passed; fi
        [ "$_sn" -gt 0 ] && _r="$_sn to review: $(printf '%s\n' "$_su" | joinl 8)" || _r="$(wc -l < "$W/suid.tsv" | tr -d ' ') SUID/SGID program(s), all expected and packaged"
    else _sev=Info; _r="File system scan skipped (--quick)"; fi
    finding HA-4005 "$SH" "Unexpected SUID / SGID programs" $_sev "$_r" "Only standard, packaged SUID/SGID programs" \
        "A SUID-root program that is not part of the distribution is a common persistence and privilege-escalation technique (GTFOBins)." \
        "Check each program; remove the SUID bit (chmod u-s) when not needed; investigate programs not owned by any package." \
        "ISO 27002:2022 8.2, 8.18; CIS Controls v8 2.5" "find / -xdev -perm -4000 output with package ownership."
    _sf=$(awk -F '\t' '$7=="yes" { print $1 " (" $2 " " $3 ":" $4 ")" }' "$W/sensitive.tsv" | joinl 8)
    _sfh=$(awk -F '\t' '$7=="yes" && $8=="High"' "$W/sensitive.tsv" | wc -l | tr -d ' ')
    if [ -n "$_sf" ]; then [ "$_sfh" -gt 0 ] && _sev=High || _sev=Medium; _r="$_sf"; else _sev=Passed; _r="Account, sudo, SSH and boot files are protected"; fi
    finding HA-4006 "$SH" "Sensitive system files with weak permissions" $_sev "$_r" "shadow / gshadow / sudoers / SSH host keys not readable by others; no system file writable by non-root" \
        "Readable password hashes can be cracked offline; writable account or sudo files give root access." \
        "Restore the distribution permissions (chmod / chown) and check the files for unauthorised changes." \
        "ISO 27002:2022 8.3, 8.5; CIS Controls v8 3.3" "ls -l of the files after remediation."
    _hm=$(awk -F '\t' '$5!="OK" { print $1 ": " $5 }' "$W/homes.tsv" | joinl 8)
    if [ -n "$_hm" ]; then _sev=Medium; _r="$_hm"; else _sev=Passed; _r="Home directories are private"; fi
    finding HA-4007 "$SH" "Home directories accessible by other users" $_sev "$_r" "Mode 750 or stricter, owned by the user" \
        "Other users can read private keys, history and documents, or plant files in the home directory." \
        "chmod 750 (or 700) the home directories and set HOME_MODE 0750 in /etc/login.defs." "ISO 27002:2022 8.3; CIS Controls v8 3.3" "ls -ld /home/* after remediation."

    # ------------------------------------------------------------ logging and detection
    LG="Logging & detection"
    _cov=$(awk -F '\t' '$3=="yes"' "$W/auditareas.tsv" | wc -l | tr -d ' '); _tot=$(awk 'NF' "$W/auditareas.tsv" | wc -l | tr -d ' ')
    _miss=$(awk -F '\t' '$3!="yes" { print $1 }' "$W/auditareas.tsv" | joinl 8)
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: kernel audit belongs to the host"
    elif [ "$AUDIT_ACTIVE" != yes ]; then _sev=High; _r="auditd $([ "$AUDIT_INST" = yes ] && echo 'installed but not running' || echo 'not installed'): file, privilege and command events are not recorded"
    elif [ "$_cov" -lt $(( _tot / 2 )) ]; then _sev=High; _r="auditd running, $_cov / $_tot key areas covered; missing: $_miss"
    elif [ "$_cov" -lt "$_tot" ]; then _sev=Medium; _r="auditd running, $_cov / $_tot key areas covered; missing: $_miss"
    else _sev=Passed; _r="auditd running, all $_tot key areas covered"; fi
    finding HA-5001 "$LG" "Kernel audit (auditd) coverage of key security events" $_sev "$_r" "auditd running with rules for identity, sudoers, execve, modules, time, logins, permissions" \
        "Without audit rules, changes to accounts, sudo rights, kernel modules and executed commands leave no trace for investigation." \
        "Install and enable auditd, deploy a reviewed rule set (CIS / Neo23x0 audit.rules), make it immutable (-e 2) and forward it to the SIEM." \
        "ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.2, 8.5" "auditctl -l output; sample events in the SIEM."
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: logs are expected on stdout / the host"
    elif [ "$JD_PERSIST" = yes ] || [ -n "$SYSLOG_D" ]; then _sev=Passed; _r="journald storage ${JD_STORAGE}${SYSLOG_D:+, $SYSLOG_D running}"
    else _sev=Medium; _r="journald storage $JD_STORAGE (volatile) and no syslog daemon: logs are lost at reboot"; fi
    finding HA-5002 "$LG" "Local log retention" $_sev "$_r" "Persistent journal or syslog files, sized for the retention policy" \
        "Volatile logs disappear at reboot, often right when an incident must be analysed." \
        "Set Storage=persistent in journald.conf (or run rsyslog) and size SystemMaxUse / logrotate for the retention policy." \
        "ISO 27002:2022 8.15; CIS Controls v8 8.3" "journalctl --disk-usage; journald.conf."
    # a forwarder counts when it runs and has a destination: a configuration file alone sends nothing
    _fw=$(awk -F '\t' '$2=="yes" && $4!="" && $4 !~ /^not found/ { print $1 " -> " $4 }' "$W/fwd.tsv" | joinl 5)
    _fwoff=$(awk -F '\t' '$2!="yes" { print $1 " (" $3 ")" }' "$W/fwd.tsv" | joinl 5)
    _fwnod=$(awk -F '\t' '$2=="yes" && ($4=="" || $4 ~ /^not found/) { print $1 " (" $3 ")" }' "$W/fwd.tsv" | joinl 5)
    _ag=$(awk -F '\t' '$2 ~ /SIEM/ && $3=="Running" { print $1 }' "$W/agents.tsv" | joinl 5)
    _edr=$(awk -F '\t' '$2=="EDR / AV" && $3=="Running" { print $1 }' "$W/agents.tsv" | joinl 5)
    if [ -n "$_fw" ] || { [ -n "$_ag" ] && [ -z "$_fwnod" ]; }; then _sev=Passed; _r="${_fw:+Remote: $_fw}${_fw:+${_ag:+; }}${_ag:+Agent(s): $_ag}"
    elif [ -n "$_fwnod" ]; then _sev=Low; _r="Agent running but no destination found in its configuration: $_fwnod. Confirm in the SIEM that this host sends events"
    elif [ -n "$_fwoff" ]; then _sev=High; _r="Forwarder configured but not running: $_fwoff: logs stay on the host${_edr:+; EDR telemetry only: $_edr}"
    elif [ -n "$_edr" ]; then _sev=Medium; _r="No log forwarding; only EDR telemetry: $_edr"
    else _sev=High; _r="No remote syslog, journal upload or SIEM agent found: logs stay on the host"; fi
    finding HA-5005 "$LG" "Central collection of logs (SIEM)" $_sev "$_r" "auth, syslog / journal and audit logs forwarded in near real time to a SIEM" \
        "Local logs can be deleted by an attacker with root rights and are never correlated: no alert can be raised." \
        "Forward at least auth / secure, the journal and audit.log to the SIEM (rsyslog omfwd with TLS, agent), and monitor the forwarding health." \
        "ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.9, 13.1" "SIEM search showing events from this host received within the last 24 hours; forwarder configuration."
    _av=$(awk -F '\t' '$2=="EDR / AV" && $3=="Running" { print $1 }' "$W/agents.tsv" | joinl 5)
    _avi=$(awk -F '\t' '$2=="EDR / AV" && $3!="Running" { print $1 " (installed, not running)" }' "$W/agents.tsv" | joinl 5)
    _cl=$(awk -F '\t' '$1=="ClamAV" { print $3 }' "$W/agents.tsv")
    _md=""; if have mdatp; then _md=$(T 30 mdatp health --field real_time_protection_enabled 2>/dev/null | head -1); fi
    if [ -n "$_av" ]; then _sev=Passed; _r="$_av${_md:+; Defender real-time protection: $_md}"; [ "$_md" = false ] && { _sev=High; }
    elif [ "$_cl" = Running ]; then _sev=Low; _r="ClamAV daemon only (on-demand scanning, no behavioural detection)"
    elif [ -n "$_avi" ]; then _sev=High; _r="$_avi"
    elif [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: runtime protection belongs to the host / platform"
    elif [ "$IS_ROOT" != 1 ]; then _sev=Info; _r="Not determined without root (processes of other users are hidden)"
    else _sev=High; _r="No EDR or anti-malware agent detected"; fi
    finding HA-5006 "$LG" "EDR / anti-malware protection active" $_sev "$_r" "An EDR (or at least an anti-malware with real-time protection) running and reporting to a console" \
        "Without an endpoint agent, malware, web shells and attacker tooling on the server are neither blocked nor reported." \
        "Deploy and onboard the corporate EDR for Linux (Defender for Endpoint, CrowdStrike, SentinelOne...); verify the host is healthy in the console." \
        "ISO 27002:2022 8.7, 8.16; CIS Controls v8 10.1, 13.7" "EDR console screenshot showing the host online with a recent check-in." \
        "Detection uses process names, executable paths and install folders of about 20 known products; an unknown or renamed agent is not recognised."
    if [ "$_cl" = Running ] || [ -n "$(awk -F '\t' '$1=="ClamAV"' "$W/agents.tsv")" ]; then
        _db=$(ls -t /var/lib/clamav/daily.c[lv]d /var/lib/clamav/daily.cld 2>/dev/null | head -1)
        if [ -n "$_db" ]; then _age=$(days_since_epoch "$(stat -c %Y "$_db")"); [ "$_age" -gt 7 ] && _sev=Medium || _sev=Passed; _r="ClamAV daily database $_age day(s) old"
        else _sev=Medium; _r="No ClamAV signature database found"; fi
        finding HA-5007 "$LG" "Anti-malware signature age" $_sev "$_r" "7 days or less (daily updates expected)" "Outdated signatures miss recent malware." \
            "Check that freshclam runs and can reach its mirror (or the internal proxy)." "ISO 27002:2022 8.7; CIS Controls v8 10.2" "freshclam log; database date."
    fi
    _ex=no; grep -qE -- '-S[[:space:]]*execve|execve' "$W/audit.rules" 2>/dev/null && _ex=yes
    _sn=no; { [ -e /etc/snoopy.ini ] || pkg_installed 'snoopy|tlog'; } && _sn=yes
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container"
    elif [ "$_ex" = yes ] || [ "$_sn" = yes ]; then _sev=Passed; _r="$([ "$_ex" = yes ] && echo 'auditd execve rule')$([ "$_ex" = yes ] && [ "$_sn" = yes ] && echo ' + ')$([ "$_sn" = yes ] && echo 'snoopy / tlog')"
    else _sev=Medium; _r="No execve audit rule and no command logger (snoopy / tlog)"; fi
    finding HA-5009 "$LG" "Command execution logging" $_sev "$_r" "Executed commands recorded (auditd execve rules, at least for root / UID 0 and privileged users)" \
        "Without command logging, an investigation cannot reconstruct what an intruder ran on the host." \
        "Add auditd rules for execve (-a always,exit -F arch=b64 -S execve -F euid=0 -k exec) or deploy snoopy / tlog; forward the events to the SIEM." \
        "ISO 27002:2022 8.15; CIS Controls v8 8.5, 8.8" "auditctl -l | grep execve; sample event in the SIEM."
    _sec=$(awk -F '\t' '{ print $1 " (key: " $2 ")" }' "$W/secrets.tsv" | awk '!s[$0]++' | joinl 8)
    if [ -n "$_sec" ]; then _sev=High; _r="Plain-text secret present (value not reproduced): $_sec"; else _sev=Passed; _r="No plain-text secret found in agent / forwarder configurations"; fi
    finding HA-5013 "$LG" "Plain-text secrets in log forwarder / agent configuration" $_sev "$_r" "Secrets stored in a keystore / vault or environment file readable by the service only" \
        "Anyone who can read the configuration obtains credentials to the SIEM or the log pipeline, often with write rights." \
        "Move the secret to the agent keystore (filebeat keystore, Splunk encrypted value...), restrict the file permissions and rotate the exposed secret." \
        "ISO 27002:2022 5.17, 8.24; CIS Controls v8 3.11" "Configuration without clear-text secrets; proof of rotation." \
        "Only the file and the key name are recorded; the secret value is never copied into the report."
    _nf=$(awk -F '\t' '$1=="Not collected"' "$W/coverage.tsv" | wc -l | tr -d ' ')
    _kn=$(awk -F '\t' '$9=="yes" && $1!="Collected" { print $3 }' "$W/coverage.tsv" | joinl 8)
    if [ "$_nf" -gt 0 ]; then _sev=Info; _r="System logs not readable: coverage not measured"
    elif [ -n "$_kn" ]; then _sev=Low; _r="Key events not seen in the window: $_kn"
    else _sev=Passed; _r="All key authentication, privilege and account events are present in the logs"; fi
    finding HA-5010 "$LG" "Key security events present in the logs" $_sev "$_r" "SSH logons, sudo usage and account changes are logged (and forwarded)" \
        "Missing events mean the corresponding attack steps cannot be detected." \
        "Check the logging configuration (rsyslog auth facility, journald, sshd LogLevel) and the forwarding filters." \
        "ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.2, 8.5" "Sample of each event type in the SIEM." \
        "An event marked 'none in window' can simply be rare (no sudo use, no account change); it is not proof of a gap."
    # OpenSSH 9.8 and later log the sessions as "sshd-session"
    _bf=$(grep -cE 'sshd(-session|-auth)?(\[[0-9]+\])?: (Failed password|Invalid user)' "$W/events.txt" 2>/dev/null); _bf=${_bf:-0}
    if [ "$_bf" -gt 0 ]; then
        _top=$(grep -E 'sshd(-session|-auth)?(\[[0-9]+\])?: (Failed password|Invalid user)' "$W/events.txt" | grep -oE 'from [0-9a-fA-F.:]+' | sort | uniq -c | sort -rn | head -5 | awk '{ print $3 " (" $1 ")" }' | joinl 5)
        [ "$_bf" -gt 1000 ] && _sev=Medium || _sev=Info
        _r="$_bf failed SSH logon(s); top sources: $_top"
    else _sev=Passed; _r="No failed SSH logon in the logs read"; fi
    finding HA-5011 "$LG" "Password guessing against SSH" $_sev "$_r" "Few failed logons; brute force blocked (fail2ban / firewall) and alerted" \
        "Sustained guessing can succeed against weak passwords and shows the host is exposed and targeted." \
        "Restrict SSH to the administration network, disable password authentication, deploy fail2ban and alert on bursts of failures." \
        "ISO 27002:2022 8.16, 8.20; CIS Controls v8 13.1" "fail2ban status; SIEM alert rule."

    # ------------------------------------------------------------ hardening
    HD="System hardening"
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: MAC profile applied by the host"
    else case "$MAC" in
        SELinux) [ "$MAC_STATE" = enforcing ] && _sev=Passed || _sev=Medium; _r="SELinux $MAC_STATE" ;;
        AppArmor) [ "${MAC_ENFORCE:-1}" -gt 0 ] 2>/dev/null && _sev=Passed || _sev=Medium; _r="AppArmor $MAC_STATE" ;;
        *) _sev=Medium; _r="No mandatory access control framework enabled" ;;
    esac; fi
    finding HA-6001 "$HD" "Mandatory access control (SELinux / AppArmor)" $_sev "$_r" "SELinux enforcing or AppArmor with enforced profiles for exposed services" \
        "Without MAC, a compromised service has every right of its Unix account and can reach any file it can read." \
        "Enable SELinux in enforcing mode (RHEL family) or AppArmor with enforced profiles (Debian / Ubuntu / SUSE)." \
        "ISO 27002:2022 8.9; CIS Controls v8 4.1" "getenforce / aa-status output."
    _hk=$(awk -F '\t' '$1=="1" && ($2=="1.40" || $2=="1.41" || $2=="1.44" || $2=="1.45" || $2=="1.46") && $4=="Failed" { print $3 " (" $6 ")" }' "$W/cis.tsv" | joinl 5)
    if [ -n "$_hk" ]; then _sev=Medium; _r="$_hk"; else _sev=Passed; _r="ASLR, ptrace restriction, link protections and eBPF restriction are set"; fi
    finding HA-6002 "$HD" "Kernel exploit mitigations" $_sev "$_r" "kernel.randomize_va_space=2, ptrace_scope>=1, protected_symlinks/hardlinks=1, unprivileged_bpf_disabled>=1" \
        "Missing mitigations make local privilege escalation and credential theft from other processes easier." \
        "Set the parameters in /etc/sysctl.d/99-hardening.conf and apply them with sysctl --system." \
        "ISO 27002:2022 8.9; CIS Controls v8 4.1" "sysctl -a output for these keys."
    case "$SECBOOT" in *enabled*) _sev=Passed ;; *disabled*) _sev=Low ;; *) _sev=Info ;; esac
    [ -n "$CONTAINER" ] && _sev=Info
    finding HA-6003 "$HD" "UEFI Secure Boot" $_sev "$SECBOOT" "Secure Boot enabled (physical and virtual machines that support it)" \
        "Without Secure Boot, a boot kit or a modified kernel / initramfs can run before any security control." \
        "Enable Secure Boot in the firmware / hypervisor settings and keep the shim / kernel signed." "ISO 27002:2022 8.9; CIS Controls v8 4.1" "mokutil --sb-state output."
}
