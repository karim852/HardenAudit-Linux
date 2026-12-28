# shellcheck shell=sh
# HardenAudit for Linux - CIS-style configuration checks.
# The checks follow the structure and intent of the CIS Benchmarks for Linux distributions
# (sections 1 to 7). Check IDs are this tool's own (section.number), not CIS recommendation numbers.

cis_section_title() {
    case "$1" in
        1) echo "Initial setup (file systems, kernel, boot, MAC)" ;;
        2) echo "Services" ;;
        3) echo "Network configuration" ;;
        4) echo "Host-based firewall" ;;
        5) echo "Access control (SSH, sudo, PAM, accounts)" ;;
        6) echo "Logging and auditing" ;;
        7) echo "System maintenance (file permissions, users and groups)" ;;
    esac
}

# cis SECTION ID SEVERITY NAME RECOMMENDED STATUS RESULT [NOTE]
cis() { rec "$W/cis.tsv" "$1" "$2" "$4" "$6" "$3" "$7" "$5" "${8:-}"; }
P=Passed; F=Failed; NA="Not applicable"
det() { rec "$W/cisdet_$1.tsv" "$2" "$3" "$4" "$5" "$6"; }   # det table section key value expected check

pf() { if "$@"; then echo "$P"; else echo "$F"; fi; }   # status from a test

chk_sysctl() {  # SEC ID SEV NAME KEY REGEX-EXPECTED HUMAN-EXPECTED
    _v=$(sysctl_get "$5")
    det sysctl "$1" "$5" "${_v:-(absent)}" "$7" "$2"
    if [ -z "$_v" ]; then cis "$1" "$2" "$3" "$4" "$5 = $7" "$NA" "parameter not present in this kernel"; return; fi
    if printf '%s' "$_v" | grep -qE "^($6)$"; then cis "$1" "$2" "$3" "$4" "$5 = $7" "$P" "$_v"; else cis "$1" "$2" "$3" "$4" "$5 = $7" "$F" "$_v"; fi
}

mod_state() {  # prints: loaded / disabled / available / absent
    _m=$1; _mu=$(printf '%s' "$_m" | tr '-' '_')
    if grep -qE "^($_m|$_mu) " /proc/modules 2>/dev/null; then echo loaded; return; fi
    if cfg_cat /etc/modprobe.d/*.conf /lib/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf 2>/dev/null | grep -qE "^(install[[:space:]]+($_m|$_mu)[[:space:]]+(/bin/(true|false)|/usr/bin/(true|false))|blacklist[[:space:]]+($_m|$_mu)$)"; then echo disabled; return; fi
    if [ -d "/lib/modules/$KERNEL" ] && have find && find "/lib/modules/$KERNEL" -name "$_m.ko*" -o -name "$_mu.ko*" 2>/dev/null | grep -q .; then echo available; return; fi
    if grep -qE "/($_m|$_mu)\.ko" "/lib/modules/$KERNEL/modules.builtin" 2>/dev/null; then echo built-in; return; fi
    echo absent
}
chk_mod() {  # SEC ID SEV MODULE [why]
    _s=$(mod_state "$4"); det modules "$1" "$4" "$_s" "disabled / not available" "$2"
    case "$_s" in
        disabled|absent) cis "$1" "$2" "$3" "Kernel module $4 is disabled${5:+ ($5)}" "not loadable (install /bin/false + blacklist)" "$P" "$_s" ;;
        *) cis "$1" "$2" "$3" "Kernel module $4 is disabled${5:+ ($5)}" "not loadable (install /bin/false + blacklist)" "$F" "$_s" ;;
    esac
}

mnt_opts() { awk -v m="$1" '$2==m { o=$4 } END { print o }' /proc/mounts 2>/dev/null; }
chk_mount_sep() {  # SEC ID SEV MOUNTPOINT
    _o=$(mnt_opts "$4"); det mounts "$1" "$4" "${_o:-(not a separate mount)}" "separate file system" "$2"
    if [ -n "$CONTAINER" ]; then cis "$1" "$2" "$3" "$4 is a separate file system" "separate partition" "$NA" "container" "Partitioning is decided by the container host."
    elif [ -n "$_o" ]; then cis "$1" "$2" "$3" "$4 is a separate file system" "separate partition" "$P" "mounted"
    else cis "$1" "$2" "$3" "$4 is a separate file system" "separate partition" "$F" "on the parent file system"; fi
}
chk_mount_opt() {  # SEC ID SEV MOUNTPOINT OPTION
    _o=$(mnt_opts "$4")
    if [ -z "$_o" ]; then cis "$1" "$2" "$3" "$5 option set on $4" "$5" "$NA" "$4 is not a separate mount"; return; fi
    case ",$_o," in *",$5,"*) cis "$1" "$2" "$3" "$5 option set on $4" "$5" "$P" "$_o" ;; *) cis "$1" "$2" "$3" "$5 option set on $4" "$5" "$F" "$_o" ;; esac
}

chk_svc_off() {  # SEC ID SEV NAME "services" "packages-regex"
    _act=""; for _s in $5; do svc_active "$_s" && _act="$_act $_s"; done
    _pk=""; [ -n "${6:-}" ] && _pk=$(awk -F '\t' -v re="^($6)$" '$1 ~ re { print $1 }' "$W/pkgs.tsv" 2>/dev/null | head -3 | tr '\n' ' ')
    if [ -n "$_act" ]; then cis "$1" "$2" "$3" "$4" "not installed / not running" "$F" "running:$_act"
    elif [ -n "$_pk" ]; then cis "$1" "$2" "$3" "$4" "not installed / not running" "$P" "installed, not running: $_pk" "Remove the package if it is not needed."
    else cis "$1" "$2" "$3" "$4" "not installed / not running" "$P" "not installed"; fi
}
chk_pkg_absent() {  # SEC ID SEV NAME regex
    _pk=$(awk -F '\t' -v re="^($5)$" '$1 ~ re { print $1 }' "$W/pkgs.tsv" 2>/dev/null | head -3 | tr '\n' ' ')
    if [ -n "$_pk" ]; then cis "$1" "$2" "$3" "$4" "not installed" "$F" "installed: $_pk"; else cis "$1" "$2" "$3" "$4" "not installed" "$P" "not installed"; fi
}
chk_perm() {  # SEC ID SEV NAME PATH MAXMODE OWNERS GROUPS
    if [ ! -e "$5" ]; then cis "$1" "$2" "$3" "$4" "mode $6 or stricter, $7:${8%% *}" "$NA" "$5 not present"; return; fi
    _st=$(fstat "$5"); _m=${_st%% *}; _o=$(echo "$_st" | cut -d' ' -f2); _g=$(echo "$_st" | cut -d' ' -f3)
    det perms "$1" "$5" "$_m $_o:$_g" "$6 $7:${8%% *}" "$2"
    _ok=1; mode_within "$_m" "$6" || _ok=0
    case " $7 " in *" $_o "*) ;; *) _ok=0 ;; esac
    case " $8 " in *" $_g "*) ;; *) _ok=0 ;; esac
    if [ $_ok = 1 ]; then cis "$1" "$2" "$3" "$4" "mode $6 or stricter, $7:${8%% *}" "$P" "$_m $_o:$_g"; else cis "$1" "$2" "$3" "$4" "mode $6 or stricter, $7:${8%% *}" "$F" "$_m $_o:$_g"; fi
}

# ------------------------------------------------------------------ section 1
baseline_s1() {
    S=1
    chk_mod $S 1.01 Low cramfs; chk_mod $S 1.02 Low freevxfs; chk_mod $S 1.03 Low hfs; chk_mod $S 1.04 Low hfsplus
    chk_mod $S 1.05 Low jffs2
    if pkg_installed snapd; then cis $S 1.06 Low "Kernel module squashfs is disabled" "not loadable" "$NA" "$(mod_state squashfs)" "Required by snapd on this host."; else chk_mod $S 1.06 Low squashfs; fi
    chk_mod $S 1.07 Low udf; chk_mod $S 1.08 Medium usb-storage "removable media"
    chk_mount_sep $S 1.10 Low /tmp
    chk_mount_opt $S 1.11 Low /tmp nodev; chk_mount_opt $S 1.12 Low /tmp nosuid; chk_mount_opt $S 1.13 Low /tmp noexec
    _o=$(mnt_opts /dev/shm)
    for _x in nodev:1.14 nosuid:1.15 noexec:1.16; do
        _op=${_x%%:*}; _id=${_x#*:}
        if [ -z "$_o" ]; then cis $S "$_id" Low "$_op option set on /dev/shm" "$_op" "$NA" "/dev/shm not mounted"
        else case ",$_o," in *",$_op,"*) cis $S "$_id" Low "$_op option set on /dev/shm" "$_op" "$P" "$_o" ;; *) cis $S "$_id" Low "$_op option set on /dev/shm" "$_op" "$F" "$_o" ;; esac; fi
    done
    chk_mount_sep $S 1.17 Low /var; chk_mount_sep $S 1.18 Low /var/tmp; chk_mount_opt $S 1.19 Low /var/tmp nosuid
    chk_mount_sep $S 1.20 Low /var/log; chk_mount_sep $S 1.21 Low /var/log/audit; chk_mount_sep $S 1.22 Low /home
    chk_mount_opt $S 1.23 Low /home nodev
    # package signature verification
    case "$PKG" in
        rpm) _g=$(cfg_val gpgcheck /etc/dnf/dnf.conf /etc/yum.conf)
             _bad=$(grep -lE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0' /etc/yum.repos.d/*.repo 2>/dev/null | tr '\n' ' ')
             if [ "${_g:-1}" != 0 ] && [ -z "$_bad" ]; then cis $S 1.30 High "Package signatures are verified (gpgcheck)" "gpgcheck=1 globally and in every repository" "$P" "gpgcheck=${_g:-1 (default)}"
             else cis $S 1.30 High "Package signatures are verified (gpgcheck)" "gpgcheck=1 globally and in every repository" "$F" "gpgcheck=${_g:-default}; disabled in: ${_bad:-none}"; fi ;;
        dpkg) _bad=$( { cfg_cat /etc/apt/apt.conf /etc/apt/apt.conf.d/* | grep -iE 'AllowUnauthenticated[[:space:]]+"?(true|1)|AllowInsecureRepositories[[:space:]]+"?(true|1)'; grep -hE '\[[^]]*trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null; grep -hiE '^Trusted:[[:space:]]*yes' /etc/apt/sources.list.d/*.sources 2>/dev/null; } | head -3 | tr '\n' ' ')
             if [ -z "$_bad" ]; then cis $S 1.30 High "Package signatures are verified (no trusted=yes / AllowUnauthenticated)" "signed repositories only" "$P" "no unauthenticated source"
             else cis $S 1.30 High "Package signatures are verified (no trusted=yes / AllowUnauthenticated)" "signed repositories only" "$F" "$_bad"; fi ;;
        apk) if grep -qE '^[^#]*--allow-untrusted' /etc/apk/repositories 2>/dev/null; then cis $S 1.30 High "Package signatures are verified" "signed repositories only" "$F" "--allow-untrusted"; else cis $S 1.30 High "Package signatures are verified" "signed repositories only" "$P" "apk verifies signatures by default"; fi ;;
        pacman) _sl=$(cfg_val SigLevel /etc/pacman.conf); case "$_sl" in *Never*) cis $S 1.30 High "Package signatures are verified (SigLevel)" "Required" "$F" "$_sl" ;; *) cis $S 1.30 High "Package signatures are verified (SigLevel)" "Required" "$P" "${_sl:-default}" ;; esac ;;
        *) cis $S 1.30 High "Package signatures are verified" "signed repositories only" "$NA" "no package manager" ;;
    esac
    # boot loader
    _gc=""; for _g in /boot/grub/grub.cfg /boot/grub2/grub.cfg; do [ -e "$_g" ] && _gc=$_g; done
    if [ -n "$CONTAINER" ] || [ -z "$_gc" ]; then
        cis $S 1.31 Medium "Boot loader password is set" "superusers + password_pbkdf2" "$NA" "${CONTAINER:+container}${CONTAINER:-no GRUB configuration found}"
        cis $S 1.32 Medium "Boot loader configuration is readable by root only" "0600 root:root" "$NA" "${CONTAINER:+container}${CONTAINER:-no GRUB configuration found}"
    else
        if [ -r "$_gc" ]; then
            if grep -qE '^[[:space:]]*set[[:space:]]+superusers' "$_gc" /boot/grub2/user.cfg 2>/dev/null && grep -qE 'password_pbkdf2|GRUB2_PASSWORD' "$_gc" /boot/grub2/user.cfg 2>/dev/null; then cis $S 1.31 Medium "Boot loader password is set" "superusers + password_pbkdf2" "$P" "set"
            else cis $S 1.31 Medium "Boot loader password is set" "superusers + password_pbkdf2" "$F" "no boot loader password"; fi
        else cis $S 1.31 Medium "Boot loader password is set" "superusers + password_pbkdf2" "$NA" "$_gc not readable (run as root)"; fi
        chk_perm $S 1.32 Medium "Boot loader configuration is readable by root only" "$_gc" 600 root root
    fi
    chk_sysctl $S 1.40 High "Address space layout randomisation (ASLR) is fully enabled" kernel.randomize_va_space 2 2
    chk_sysctl $S 1.41 Medium "ptrace is restricted (Yama)" kernel.yama.ptrace_scope '[1-3]' ">= 1"
    chk_sysctl $S 1.42 Low "Kernel log is restricted to privileged users" kernel.dmesg_restrict 1 1
    chk_sysctl $S 1.43 Low "Kernel pointers are hidden" kernel.kptr_restrict '[12]' ">= 1"
    chk_sysctl $S 1.44 Low "Unprivileged eBPF is disabled" kernel.unprivileged_bpf_disabled '[12]' ">= 1"
    chk_sysctl $S 1.45 Medium "Symbolic link protection is enabled" fs.protected_symlinks 1 1
    chk_sysctl $S 1.46 Medium "Hard link protection is enabled" fs.protected_hardlinks 1 1
    chk_sysctl $S 1.47 Low "Core dumps of SUID programs are disabled" fs.suid_dumpable 0 0
    _hc=$(cfg_cat /etc/security/limits.conf /etc/security/limits.d/*.conf | awk '$1=="*" && $2=="hard" && $3=="core" { print $4 }' | tail -1)
    _sd=$(cfg_last Storage /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf)
    if [ "$_hc" = 0 ] || [ "$_sd" = none ]; then cis $S 1.48 Low "Core dumps are restricted" "* hard core 0 (or systemd-coredump Storage=none)" "$P" "hard core ${_hc:-unset}, coredump Storage=${_sd:-default}"
    else cis $S 1.48 Low "Core dumps are restricted" "* hard core 0 (or systemd-coredump Storage=none)" "$F" "hard core ${_hc:-unset}, coredump Storage=${_sd:-default}"; fi
    # MAC
    case "$MAC" in
        SELinux) [ "$MAC_STATE" = enforcing ] && cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor with enforced profiles" "$P" "SELinux $MAC_STATE" || cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor with enforced profiles" "$F" "SELinux $MAC_STATE" ;;
        AppArmor) if [ "${MAC_ENFORCE:-1}" -gt 0 ] 2>/dev/null; then cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor with enforced profiles" "$P" "AppArmor $MAC_STATE"; else cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor with enforced profiles" "$F" "AppArmor $MAC_STATE"; fi ;;
        *) if [ -n "$CONTAINER" ]; then cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor" "$NA" "container (MAC is applied by the host)"; else cis $S 1.50 Medium "Mandatory access control is enforcing (SELinux / AppArmor)" "SELinux enforcing or AppArmor" "$F" "no MAC framework enabled"; fi ;;
    esac
    if pkg_installed 'aide|tripwire|samhain|aide-common'; then cis $S 1.51 Medium "File integrity monitoring is installed (AIDE)" "AIDE (or equivalent) installed and scheduled" "$P" "$(awk -F '\t' '$1 ~ /^(aide|tripwire|samhain)$/ { print $1; exit }' "$W/pkgs.tsv")"
    else cis $S 1.51 Medium "File integrity monitoring is installed (AIDE)" "AIDE (or equivalent) installed and scheduled" "$F" "not installed"; fi
    chk_pkg_absent $S 1.52 Low "prelink is not installed" prelink
    for _b in /etc/issue:1.53 /etc/issue.net:1.54 /etc/motd:1.55; do
        _f=${_b%%:*}; _id=${_b#*:}
        if [ ! -s "$_f" ]; then cis $S "$_id" Low "Login banner $_f does not disclose the OS" "no OS name or \\m \\r \\s \\v escapes" "$NA" "empty or absent"
        elif grep -qiE '\\[mrsv]|ubuntu|debian|centos|red hat|rocky|alma|fedora|suse|alpine|kernel' "$_f"; then cis $S "$_id" Low "Login banner $_f does not disclose the OS" "no OS name or \\m \\r \\s \\v escapes" "$F" "$(head -c 80 "$_f" | tr '\n' ' ')"
        else cis $S "$_id" Low "Login banner $_f does not disclose the OS" "no OS name or \\m \\r \\s \\v escapes" "$P" "no OS information"; fi
    done
    if [ "$GRAPHICAL" = 1 ]; then
        _al=$(cfg_cat /etc/gdm3/custom.conf /etc/gdm/custom.conf /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/sddm.conf /etc/sddm.conf.d/*.conf | grep -iE '^(AutomaticLoginEnable[[:space:]]*=[[:space:]]*true|autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]+|User[[:space:]]*=[[:space:]]*[^[:space:]]+)' | head -1)
        if [ -n "$_al" ]; then cis $S 1.56 Medium "Graphical automatic login is disabled" "no automatic login" "$F" "$_al"; else cis $S 1.56 Medium "Graphical automatic login is disabled" "no automatic login" "$P" "not configured"; fi
    else cis $S 1.56 Medium "Graphical automatic login is disabled" "no automatic login" "$NA" "no display manager"; fi
}

# ------------------------------------------------------------------ section 2
baseline_s2() {
    S=2
    if [ -n "$CONTAINER" ]; then cis $S 2.01 Medium "Time synchronisation is in use" "chrony / systemd-timesyncd / ntpd active" "$NA" "container (clock of the host)"
    elif [ -n "$TIME_SVC" ]; then cis $S 2.01 Medium "Time synchronisation is in use" "chrony / systemd-timesyncd / ntpd active" "$P" "$TIME_SVC (synchronised: $TIME_SYNC)"
    else cis $S 2.01 Medium "Time synchronisation is in use" "chrony / systemd-timesyncd / ntpd active" "$F" "no time synchronisation service running"; fi
    if [ "$ROLE" = Workstation ]; then cis $S 2.02 Low "X Window server is not installed (servers)" "not installed" "$NA" "workstation"
    else chk_pkg_absent $S 2.02 Low "X Window server is not installed (servers)" 'xserver-xorg|xserver-xorg-core|xorg-x11-server-Xorg|xorg-server'; fi
    chk_svc_off $S 2.03 Medium "Avahi (mDNS) daemon is not running" "avahi-daemon" "avahi-daemon"
    if [ "$ROLE" = Workstation ]; then cis $S 2.04 Low "Print server (CUPS) is not running (servers)" "not running" "$NA" "workstation"; else chk_svc_off $S 2.04 Low "Print server (CUPS) is not running (servers)" "cups cupsd" "cups"; fi
    chk_svc_off $S 2.05 Medium "DHCP server is not running" "isc-dhcp-server dhcpd kea-dhcp4-server kea-dhcp4" "isc-dhcp-server|dhcp-server|kea"
    chk_svc_off $S 2.06 Low "DNS server is not running" "named bind9 unbound" "bind9|bind|unbound"
    chk_svc_off $S 2.07 Medium "FTP server is not running" "vsftpd proftpd pure-ftpd" "vsftpd|proftpd|proftpd-basic|pure-ftpd"
    chk_svc_off $S 2.08 Low "Web server is not running (unless required)" "apache2 httpd nginx lighttpd" "apache2|httpd|nginx|lighttpd"
    chk_svc_off $S 2.09 Low "IMAP / POP3 server is not running" "dovecot cyrus-imapd" "dovecot-core|dovecot|cyrus-imapd"
    chk_svc_off $S 2.10 Low "Samba is not running (unless required)" "smbd smb nmbd" "samba"
    chk_svc_off $S 2.11 Low "HTTP proxy is not running" "squid" "squid"
    chk_svc_off $S 2.12 Medium "SNMP agent is not running" "snmpd" "snmpd|net-snmp"
    chk_svc_off $S 2.13 High "NIS server is not running" "ypserv" "ypserv|nis"
    chk_svc_off $S 2.14 High "Telnet server is not running" "telnetd in.telnetd telnet.socket" "telnetd|telnet-server|inetutils-telnetd|telnetd-ssl"
    chk_svc_off $S 2.15 Medium "TFTP server is not running" "tftpd in.tftpd tftp.socket tftpd-hpa" "tftpd-hpa|tftp-server|atftpd"
    chk_svc_off $S 2.16 Medium "rsync daemon is not running" "rsync rsyncd" ""
    chk_svc_off $S 2.17 Medium "inetd / xinetd is not running" "xinetd inetd openbsd-inetd" "xinetd|openbsd-inetd|inetutils-inetd"
    chk_svc_off $S 2.18 Low "LDAP server is not running" "slapd" "slapd|openldap-servers"
    chk_svc_off $S 2.19 Low "NFS server is not running (unless required)" "nfs-server nfs-kernel-server nfsd" "nfs-kernel-server"
    if svc_active nfs-server nfs-kernel-server nfsd; then cis $S 2.20 Low "rpcbind is not running (unless NFS is served)" "not running" "$NA" "NFS server running"
    else chk_svc_off $S 2.20 Low "rpcbind is not running (unless NFS is served)" "rpcbind rpcbind.socket" ""; fi
    _mta=$(awk -F '\t' '$1=="TCP" && ($3==25 || $3==465 || $3==587) && $4!="Loopback only" { print $2 ":" $3 " (" $6 ")" }' "$W/ports.tsv" 2>/dev/null | head -3 | tr '\n' ' ')
    if [ -n "$_mta" ]; then cis $S 2.21 Medium "Mail transfer agent listens on loopback only" "127.0.0.1:25 only (unless mail relay)" "$F" "$_mta"
    else cis $S 2.21 Medium "Mail transfer agent listens on loopback only" "127.0.0.1:25 only (unless mail relay)" "$P" "no MTA on external interfaces"; fi
    chk_pkg_absent $S 2.30 Low "Telnet client is not installed" 'telnet|inetutils-telnet'
    chk_pkg_absent $S 2.31 Medium "rsh client is not installed" 'rsh-client|rsh|rsh-redone-client'
    chk_pkg_absent $S 2.32 Low "NIS client is not installed" 'nis|ypbind|yp-tools'
    chk_pkg_absent $S 2.33 Low "talk client is not installed" 'talk|talk-client'
    chk_pkg_absent $S 2.34 Low "FTP / TFTP clients are not installed" 'ftp|tnftp|tftp|tftp-hpa|lftp'
}

# ------------------------------------------------------------------ section 3
baseline_s3() {
    S=3
    _fwd_note=""; { pkg_installed 'docker-ce|docker.io|docker|containerd|podman|kubelet|libvirt-daemon|lxd' || proc_running 'dockerd|containerd|kubelet|libvirtd'; } && _fwd_note="A container or virtualisation runtime is installed: forwarding may be required."
    _v=$(sysctl_get net.ipv4.ip_forward); det sysctl $S net.ipv4.ip_forward "$_v" 0 3.01
    if [ "$_v" = 0 ]; then cis $S 3.01 Medium "IPv4 forwarding is disabled (not a router)" "net.ipv4.ip_forward = 0" "$P" "$_v"; else cis $S 3.01 Medium "IPv4 forwarding is disabled (not a router)" "net.ipv4.ip_forward = 0" "$F" "${_v:-absent}" "$_fwd_note"; fi
    chk_sysctl $S 3.02 Medium "IPv6 forwarding is disabled (not a router)" net.ipv6.conf.all.forwarding 0 0
    chk_sysctl $S 3.03 Medium "ICMP redirects are not sent" net.ipv4.conf.all.send_redirects 0 0
    chk_sysctl $S 3.04 Medium "ICMP redirects are not sent (default)" net.ipv4.conf.default.send_redirects 0 0
    chk_sysctl $S 3.05 Medium "Source-routed packets are refused" net.ipv4.conf.all.accept_source_route 0 0
    chk_sysctl $S 3.06 Medium "Source-routed packets are refused (default)" net.ipv4.conf.default.accept_source_route 0 0
    chk_sysctl $S 3.07 Medium "Source-routed IPv6 packets are refused" net.ipv6.conf.all.accept_source_route 0 0
    chk_sysctl $S 3.08 Medium "ICMP redirects are not accepted" net.ipv4.conf.all.accept_redirects 0 0
    chk_sysctl $S 3.09 Medium "ICMP redirects are not accepted (default)" net.ipv4.conf.default.accept_redirects 0 0
    chk_sysctl $S 3.10 Medium "IPv6 ICMP redirects are not accepted" net.ipv6.conf.all.accept_redirects 0 0
    chk_sysctl $S 3.11 Medium "Secure ICMP redirects are not accepted" net.ipv4.conf.all.secure_redirects 0 0
    chk_sysctl $S 3.12 Low "Suspicious packets are logged" net.ipv4.conf.all.log_martians 1 1
    chk_sysctl $S 3.13 Low "Broadcast ICMP requests are ignored" net.ipv4.icmp_echo_ignore_broadcasts 1 1
    chk_sysctl $S 3.14 Low "Bogus ICMP responses are ignored" net.ipv4.icmp_ignore_bogus_error_responses 1 1
    chk_sysctl $S 3.15 Low "Reverse path filtering is enabled" net.ipv4.conf.all.rp_filter '[12]' "1 (strict) or 2"
    chk_sysctl $S 3.16 Low "Reverse path filtering is enabled (default)" net.ipv4.conf.default.rp_filter '[12]' "1 (strict) or 2"
    chk_sysctl $S 3.17 Medium "TCP SYN cookies are enabled" net.ipv4.tcp_syncookies 1 1
    chk_sysctl $S 3.18 Low "IPv6 router advertisements are not accepted" net.ipv6.conf.all.accept_ra 0 0
    chk_mod $S 3.20 Low dccp "uncommon protocol"; chk_mod $S 3.21 Low sctp "uncommon protocol"
    chk_mod $S 3.22 Low rds "uncommon protocol"; chk_mod $S 3.23 Low tipc "uncommon protocol"
    if [ "$ROLE" = Server ] && [ -d /sys/class/net ] && ls -d /sys/class/net/*/wireless >/dev/null 2>&1; then
        cis $S 3.24 Low "Wireless interfaces are disabled (servers)" "no wireless interface" "$F" "$(ls -d /sys/class/net/*/wireless | cut -d/ -f5 | tr '\n' ' ')"
    else cis $S 3.24 Low "Wireless interfaces are disabled (servers)" "no wireless interface" "$P" "none"; fi
}

# ------------------------------------------------------------------ section 4
baseline_s4() {
    S=4
    _inst=$(awk -F '\t' '{ print $1 }' "$W/fwprod.tsv" 2>/dev/null | tr '\n' ' ')
    if [ -n "$CONTAINER" ]; then
        cis $S 4.01 High "A host firewall is installed" "ufw, firewalld, nftables or iptables" "$NA" "container (filtering by the host / orchestrator)"
        cis $S 4.02 High "The host firewall is active with a default-deny inbound policy" "active, inbound default deny" "$NA" "container"
        cis $S 4.03 Low "A single firewall manager is active" "one of ufw / firewalld / nftables" "$NA" "container"
        return
    fi
    if [ -n "$_inst" ] || have nft || have iptables; then cis $S 4.01 High "A host firewall is installed" "ufw, firewalld, nftables or iptables" "$P" "${_inst:-iptables / nftables tools}"
    else cis $S 4.01 High "A host firewall is installed" "ufw, firewalld, nftables or iptables" "$F" "none"; fi
    if [ "$FW_ACTIVE" = yes ] && [ "$FW_DEFAULT_IN" = deny ]; then cis $S 4.02 High "The host firewall is active with a default-deny inbound policy" "active, inbound default deny" "$P" "$FW_PRODUCT, inbound default deny"
    elif [ "$FW_ACTIVE" = yes ]; then cis $S 4.02 High "The host firewall is active with a default-deny inbound policy" "active, inbound default deny" "$F" "$FW_PRODUCT active, inbound default: $FW_DEFAULT_IN"
    elif [ "$IS_ROOT" = 1 ]; then cis $S 4.02 High "The host firewall is active with a default-deny inbound policy" "active, inbound default deny" "$F" "no active host firewall"
    else cis $S 4.02 High "The host firewall is active with a default-deny inbound policy" "active, inbound default deny" "$NA" "not determined without root"; fi
    _mgr=0; for _x in ufw firewalld; do awk -F '\t' -v p=$_x '$1==p && $2=="active" { f=1 } END { exit !f }' "$W/fwprod.tsv" 2>/dev/null && _mgr=$((_mgr+1)); done
    if [ "$_mgr" -le 1 ]; then cis $S 4.03 Low "A single firewall manager is active" "one of ufw / firewalld" "$P" "$_mgr manager(s) active"
    else cis $S 4.03 Low "A single firewall manager is active" "one of ufw / firewalld" "$F" "ufw and firewalld both active"; fi
    if [ "$FW_PRODUCT" = ufw ]; then
        _lg=$(awk -F': ' '/^Logging:/{print $2; exit}' "$W/ufw.raw" 2>/dev/null); [ -n "$_lg" ] || _lg=$(cfg_val LOGLEVEL /etc/ufw/ufw.conf)
        case "$_lg" in off*|'') cis $S 4.04 Low "Firewall logging is enabled" "logging on (low or higher)" "$F" "${_lg:-unknown}" ;; *) cis $S 4.04 Low "Firewall logging is enabled" "logging on (low or higher)" "$P" "$_lg" ;; esac
    elif [ "$FW_PRODUCT" = firewalld ]; then
        _ld=$(cfg_val LogDenied /etc/firewalld/firewalld.conf); case "${_ld:-off}" in off) cis $S 4.04 Low "Firewall logging is enabled" "LogDenied=all or unicast" "$F" "LogDenied=${_ld:-off}" ;; *) cis $S 4.04 Low "Firewall logging is enabled" "LogDenied=all or unicast" "$P" "LogDenied=$_ld" ;; esac
    elif [ "$FW_ACTIVE" = yes ]; then
        if grep -qE ' log |LOG' "$W/nft.raw" "$W/ipt.raw" 2>/dev/null; then cis $S 4.04 Low "Firewall logging is enabled" "log rule for dropped packets" "$P" "log rule present"; else cis $S 4.04 Low "Firewall logging is enabled" "log rule for dropped packets" "$F" "no log rule"; fi
    else cis $S 4.04 Low "Firewall logging is enabled" "logging on" "$NA" "no active firewall"; fi
}

# ------------------------------------------------------------------ section 5
baseline_s5() {
    S=5
    # cron
    if svc_active cron crond cronie; then cis $S 5.01 Low "Cron daemon is enabled" "cron running" "$P" "running"
    elif [ -n "$CONTAINER" ]; then cis $S 5.01 Low "Cron daemon is enabled" "cron running" "$NA" "container"
    else cis $S 5.01 Low "Cron daemon is enabled" "cron running" "$F" "not running"; fi
    chk_perm $S 5.02 Medium "/etc/crontab permissions" /etc/crontab 600 root root
    for _d in cron.hourly:5.03 cron.daily:5.04 cron.weekly:5.05 cron.monthly:5.06 cron.d:5.07; do chk_perm $S "${_d#*:}" Low "/etc/${_d%%:*} permissions" "/etc/${_d%%:*}" 700 root root; done
    if [ -e /etc/cron.allow ]; then cis $S 5.08 Low "Cron is restricted to authorised users (cron.allow)" "/etc/cron.allow exists" "$P" "present"
    elif [ -e /etc/crontab ] || [ -d /etc/cron.d ]; then cis $S 5.08 Low "Cron is restricted to authorised users (cron.allow)" "/etc/cron.allow exists" "$F" "no cron.allow"
    else cis $S 5.08 Low "Cron is restricted to authorised users (cron.allow)" "/etc/cron.allow exists" "$NA" "cron not installed"; fi
    # SSH
    if [ "$SSH_PRESENT" = 1 ]; then
        chk_perm $S 5.10 Medium "sshd_config is readable by root only" /etc/ssh/sshd_config 600 root root
        _bad=""; for _k in /etc/ssh/ssh_host_*_key; do [ -e "$_k" ] || continue; _m=$(fmode "$_k"); mode_within "$_m" 640 || _bad="$_bad ${_k##*/}($_m)"; [ "$(fowner "$_k")" = root ] || _bad="$_bad ${_k##*/}(owner)"; done
        if [ -z "$_bad" ]; then cis $S 5.11 High "SSH private host keys are protected" "0600 (0640 group ssh_keys) root" "$P" "OK"; else cis $S 5.11 High "SSH private host keys are protected" "0600 (0640 group ssh_keys) root" "$F" "$_bad"; fi
        while IFS=';' read -r _id _sev _name _key _re _exp; do
            _v=$(sshget "$_key"); det ssh $S "$_key" "${_v:-(not set)}" "$_exp" "$_id"
            if printf '%s' "$_v" | grep -qiE "^($_re)$"; then cis $S "$_id" "$_sev" "$_name" "$_exp" "$P" "$_key ${_v}"
            else cis $S "$_id" "$_sev" "$_name" "$_exp" "$F" "$_key ${_v:-(not set)}"; fi
        done <<'EOF'
5.12;Medium;SSH root login is disabled;permitrootlogin;no;PermitRootLogin no
5.13;High;SSH empty passwords are refused;permitemptypasswords;no;PermitEmptyPasswords no
5.14;Medium;SSH host-based authentication is disabled;hostbasedauthentication;no;HostbasedAuthentication no
5.15;Medium;SSH ignores .rhosts files;ignorerhosts;yes;IgnoreRhosts yes
5.16;Low;SSH X11 forwarding is disabled;x11forwarding;no;X11Forwarding no
5.17;Low;SSH MaxAuthTries is 4 or less;maxauthtries;[1-4];MaxAuthTries 4 or less
5.18;Low;SSH LoginGraceTime is 60 seconds or less;logingracetime;([1-9]|[1-5][0-9]|60);LoginGraceTime 1-60
5.19;Low;SSH idle sessions are terminated;clientaliveinterval;([1-9]|[1-9][0-9]|[1-8][0-9][0-9]|900);ClientAliveInterval 1-900
5.20;Low;SSH log level is INFO or VERBOSE;loglevel;(INFO|VERBOSE);LogLevel INFO or VERBOSE
5.21;Medium;SSH user environment is not processed;permituserenvironment;no;PermitUserEnvironment no
5.22;Low;SSH TCP forwarding is disabled;allowtcpforwarding;no;AllowTcpForwarding no
5.23;Low;SSH uses PAM;usepam;yes;UsePAM yes
5.24;Low;SSH password authentication is disabled (keys or MFA);passwordauthentication;no;PasswordAuthentication no
5.25;Low;SSH MaxSessions is 10 or less;maxsessions;([1-9]|10);MaxSessions 10 or less
EOF
        _ca=$(sshget clientalivecountmax); if [ -n "$_ca" ] && [ "$_ca" -le 3 ] 2>/dev/null && [ "$_ca" -ge 1 ]; then cis $S 5.26 Low "SSH ClientAliveCountMax is 3 or less" "ClientAliveCountMax 1-3" "$P" "$_ca"; else cis $S 5.26 Low "SSH ClientAliveCountMax is 3 or less" "ClientAliveCountMax 1-3" "$F" "${_ca:-not set}"; fi
        _ci=$(sshget ciphers); _w=$(printf '%s' "$_ci" | tr ',' '\n' | grep -iE 'cbc|arcfour|3des|blowfish|cast128|rijndael' | tr '\n' ' ')
        if [ -z "$_w" ]; then cis $S 5.27 Medium "SSH uses strong ciphers only" "no CBC / 3DES / arcfour" "$P" "${_ci:-OpenSSH defaults}"; else cis $S 5.27 Medium "SSH uses strong ciphers only" "no CBC / 3DES / arcfour" "$F" "weak: $_w"; fi
        _ma=$(sshget macs); _w=$(printf '%s' "$_ma" | tr ',' '\n' | grep -iE 'md5|-96|umac-64@|^hmac-sha1$|^hmac-sha1-etm' | tr '\n' ' ')
        if [ -z "$_w" ]; then cis $S 5.28 Medium "SSH uses strong MAC algorithms only" "no MD5 / SHA-1 / 96-bit MACs" "$P" "${_ma:-OpenSSH defaults}"; else cis $S 5.28 Medium "SSH uses strong MAC algorithms only" "no MD5 / SHA-1 / 96-bit MACs" "$F" "weak: $_w"; fi
        _kx=$(sshget kexalgorithms); _w=$(printf '%s' "$_kx" | tr ',' '\n' | grep -iE 'group1-sha1|group14-sha1|group-exchange-sha1' | tr '\n' ' ')
        if [ -z "$_w" ]; then cis $S 5.29 Medium "SSH uses strong key exchange algorithms only" "no SHA-1 key exchange" "$P" "${_kx:-OpenSSH defaults}"; else cis $S 5.29 Medium "SSH uses strong key exchange algorithms only" "no SHA-1 key exchange" "$F" "weak: $_w"; fi
        _al="$(sshget allowusers)$(sshget allowgroups)$(sshget denyusers)$(sshget denygroups)"
        if [ -n "$_al" ]; then cis $S 5.30 Low "SSH access is limited to named users or groups" "AllowUsers / AllowGroups" "$P" "configured"; else cis $S 5.30 Low "SSH access is limited to named users or groups" "AllowUsers / AllowGroups" "$F" "any account may log in"; fi
        _bn=$(sshget banner); if [ -n "$_bn" ] && [ "$_bn" != none ]; then cis $S 5.31 Low "SSH warning banner is configured" "Banner /etc/issue.net" "$P" "$_bn"; else cis $S 5.31 Low "SSH warning banner is configured" "Banner /etc/issue.net" "$F" "none"; fi
    else
        for _id in 5.10 5.11 5.12 5.13 5.14 5.15 5.16 5.17 5.18 5.19 5.20 5.21 5.22 5.23 5.24 5.25 5.26 5.27 5.28 5.29 5.30 5.31; do cis $S "$_id" Low "SSH server check" "-" "$NA" "OpenSSH server not installed"; done
    fi
    # sudo
    if have sudo || [ -e /etc/sudoers ]; then
        _sc=$(cat "$W/sudoers.cfg" 2>/dev/null)
        if [ "$SUDOERS_OK" = 1 ]; then
            if printf '%s\n' "$_sc" | grep -qE '^Defaults[[:space:]].*use_pty'; then cis $S 5.40 Low "sudo commands use a pseudo terminal" "Defaults use_pty" "$P" "use_pty"; else cis $S 5.40 Low "sudo commands use a pseudo terminal" "Defaults use_pty" "$F" "not set"; fi
            if printf '%s\n' "$_sc" | grep -qE '^Defaults[[:space:]].*logfile[[:space:]]*='; then cis $S 5.41 Low "sudo has a dedicated log file" "Defaults logfile=/var/log/sudo.log" "$P" "set"; else cis $S 5.41 Low "sudo has a dedicated log file" "Defaults logfile=/var/log/sudo.log" "$F" "not set (syslog only)"; fi
            _np=$(awk -F '\t' '$4=="yes" { print $2 }' "$W/sudoers.tsv" | awk '!s[$0]++' | head -5 | tr '\n' ' ')
            if [ -z "$_np" ]; then cis $S 5.42 Medium "sudo always requires re-authentication (no NOPASSWD)" "no NOPASSWD rule" "$P" "none"; else cis $S 5.42 Medium "sudo always requires re-authentication (no NOPASSWD)" "no NOPASSWD rule" "$F" "NOPASSWD for: $_np"; fi
            if printf '%s\n' "$_sc" | grep -qE '^Defaults[[:space:]].*!authenticate'; then cis $S 5.43 High "sudo authentication is not disabled globally" "no Defaults !authenticate" "$F" "!authenticate"; else cis $S 5.43 High "sudo authentication is not disabled globally" "no Defaults !authenticate" "$P" "not disabled"; fi
            _tt=$(printf '%s\n' "$_sc" | sed -n 's/.*timestamp_timeout[[:space:]]*=[[:space:]]*\(-\?[0-9]*\).*/\1/p' | tail -1)
            if [ -z "$_tt" ] || { [ "$_tt" -ge 0 ] && [ "$_tt" -le 15 ]; } 2>/dev/null; then cis $S 5.44 Low "sudo authentication timeout is 15 minutes or less" "timestamp_timeout <= 15" "$P" "${_tt:-default (15)}"; else cis $S 5.44 Low "sudo authentication timeout is 15 minutes or less" "timestamp_timeout <= 15" "$F" "$_tt"; fi
        else for _id in 5.40 5.41 5.42 5.43 5.44; do cis $S "$_id" Low "sudo configuration check" "-" "$NA" "/etc/sudoers not readable (run as root)"; done; fi
    else for _id in 5.40 5.41 5.42 5.43 5.44; do cis $S "$_id" Low "sudo configuration check" "-" "$NA" "sudo not installed"; done; fi
    if cfg_cat /etc/pam.d/su | grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so.*use_uid'; then cis $S 5.45 Low "Access to su is restricted to a group (pam_wheel)" "pam_wheel.so use_uid group=..." "$P" "pam_wheel"
    elif [ -e /etc/pam.d/su ]; then cis $S 5.45 Low "Access to su is restricted to a group (pam_wheel)" "pam_wheel.so use_uid group=..." "$F" "any user can try su"
    else cis $S 5.45 Low "Access to su is restricted to a group (pam_wheel)" "pam_wheel.so" "$NA" "no PAM su configuration"; fi
    # password policy (PAM / login.defs)
    _pam=$(cfg_cat /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/passwd /etc/pam.d/base-auth 2>/dev/null)
    _ml=$(cfg_val minlen /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf); [ -n "$_ml" ] || _ml=$(printf '%s\n' "$_pam" | sed -n 's/.*pam_pwquality.so.*minlen=\([0-9]*\).*/\1/p; s/.*pam_cracklib.so.*minlen=\([0-9]*\).*/\1/p' | head -1)
    _pq=no; printf '%s\n' "$_pam" | grep -qE 'pam_pwquality|pam_cracklib|pam_passwdqc' && _pq=yes
    det policy $S "pwquality minlen" "${_ml:-not set}" ">= 14" 5.50
    if [ "$_pq" = yes ] && [ "${_ml:-0}" -ge 14 ] 2>/dev/null; then cis $S 5.50 Medium "Minimum password length is 14 or more" "pam_pwquality minlen >= 14" "$P" "minlen $_ml"
    else cis $S 5.50 Medium "Minimum password length is 14 or more" "pam_pwquality minlen >= 14" "$F" "$([ "$_pq" = yes ] && echo "minlen ${_ml:-default 8}" || echo 'no password quality module in PAM')"; fi
    _mc=$(cfg_val minclass /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf)
    _cr=$(cfg_cat /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf | grep -cE '^(dcredit|ucredit|lcredit|ocredit)[[:space:]]*=[[:space:]]*-[1-9]')
    if [ "$_pq" = yes ] && { [ "${_mc:-0}" -ge 3 ] 2>/dev/null || [ "$_cr" -ge 3 ]; }; then cis $S 5.51 Low "Password complexity is required" "minclass >= 3 (or 3 credit rules)" "$P" "minclass ${_mc:-?}, credit rules $_cr"
    else cis $S 5.51 Low "Password complexity is required" "minclass >= 3 (or 3 credit rules)" "$F" "minclass ${_mc:-not set}, credit rules $_cr"; fi
    _dn=$(printf '%s\n' "$_pam" | sed -n 's/.*pam_faillock.so.*deny=\([0-9]*\).*/\1/p; s/.*pam_tally2.so.*deny=\([0-9]*\).*/\1/p' | head -1)
    [ -n "$_dn" ] || { printf '%s\n' "$_pam" | grep -q pam_faillock && _dn=$(cfg_val deny /etc/security/faillock.conf) && [ -z "$_dn" ] && _dn=3; }
    det policy $S "lockout deny" "${_dn:-not configured}" "1-5" 5.52
    if [ -n "$_dn" ] && [ "$_dn" -ge 1 ] && [ "$_dn" -le 5 ] 2>/dev/null; then cis $S 5.52 Medium "Accounts are locked after repeated failed logons" "pam_faillock deny 1-5" "$P" "deny=$_dn"
    else cis $S 5.52 Medium "Accounts are locked after repeated failed logons" "pam_faillock deny 1-5" "$F" "${_dn:+deny=$_dn}${_dn:-no lockout module}"; fi
    _rm=$(printf '%s\n' "$_pam" | sed -n 's/.*pam_pwhistory.so.*remember=\([0-9]*\).*/\1/p; s/.*pam_unix.so.*remember=\([0-9]*\).*/\1/p' | head -1)
    [ -n "$_rm" ] || _rm=$(cfg_val remember /etc/security/pwhistory.conf)
    if [ "${_rm:-0}" -ge 5 ] 2>/dev/null; then cis $S 5.53 Low "Password reuse is limited" "remember >= 5" "$P" "remember=$_rm"; else cis $S 5.53 Low "Password reuse is limited" "remember >= 5" "$F" "remember=${_rm:-not set}"; fi
    _em=$(cfg_val ENCRYPT_METHOD /etc/login.defs)
    _ph=$(printf '%s\n' "$_pam" | grep -E 'pam_unix.so' | grep -oE 'sha512|yescrypt|md5|bigcrypt|sha256|blowfish' | head -1)
    _hal=${_ph:-${_em:-unknown}}
    if printf '%s' "$_hal" | grep -qiE '^(sha512|yescrypt|blowfish)$'; then cis $S 5.54 Medium "Strong password hashing algorithm" "SHA512 or yescrypt" "$P" "$_hal"; else cis $S 5.54 Medium "Strong password hashing algorithm" "SHA512 or yescrypt" "$F" "$_hal"; fi
    for _x in "PASS_MAX_DAYS;5.55;Low;Maximum password age is 365 days or less;365 or less;le;365" "PASS_MIN_DAYS;5.56;Low;Minimum password age is 1 day or more;1 or more;ge;1" "PASS_WARN_AGE;5.57;Low;Password expiry warning is 7 days or more;7 or more;ge;7"; do
        IFS=';' read -r _k _id _sev _n _e _op _lim <<EOF
$_x
EOF
        _v=$(cfg_val "$_k" /etc/login.defs); det policy $S "$_k (login.defs)" "${_v:-not set}" "$_e" "$_id"
        if [ -n "$_v" ] && [ "$_v" -"$_op" "$_lim" ] 2>/dev/null; then cis $S "$_id" "$_sev" "$_n" "$_k $_e" "$P" "$_v"; else cis $S "$_id" "$_sev" "$_n" "$_k $_e" "$F" "${_v:-not set}"; fi
    done
    _in=$(sed -n 's/^INACTIVE=//p' /etc/default/useradd 2>/dev/null)
    if [ -n "$_in" ] && [ "$_in" -ge 0 ] && [ "$_in" -le 45 ] 2>/dev/null; then cis $S 5.58 Low "Accounts are disabled after password expiry (inactivity)" "INACTIVE 45 or less" "$P" "$_in"; else cis $S 5.58 Low "Accounts are disabled after password expiry (inactivity)" "INACTIVE 45 or less" "$F" "${_in:-not set (-1)}"; fi
    _um=$(cfg_val UMASK /etc/login.defs); _pu=$(cfg_cat /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/bashrc 2>/dev/null | sed -n 's/^umask[[:space:]]\+\([0-7]*\).*/\1/p' | tail -1)
    _u=${_pu:-$_um}
    if [ -n "$_u" ] && [ $(( 0$_u & 027 )) -eq $(( 027 )) ] 2>/dev/null; then cis $S 5.59 Low "Default umask is 027 or stricter" "umask 027" "$P" "$_u"; else cis $S 5.59 Low "Default umask is 027 or stricter" "umask 027" "$F" "${_u:-not set (022)}"; fi
    _tm=$(cfg_cat /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/bashrc 2>/dev/null | sed -n 's/.*TMOUT=\([0-9]*\).*/\1/p' | tail -1)
    if [ -n "$_tm" ] && [ "$_tm" -ge 1 ] && [ "$_tm" -le 900 ] 2>/dev/null; then cis $S 5.60 Low "Idle shell sessions time out" "TMOUT 900 or less" "$P" "$_tm"; else cis $S 5.60 Low "Idle shell sessions time out" "TMOUT 900 or less" "$F" "${_tm:-not set}"; fi
    _rg=$(awk -F: '$1=="root" { print $4 }' /etc/passwd)
    if [ "$_rg" = 0 ]; then cis $S 5.61 Low "root's primary group is GID 0" "GID 0" "$P" "0"; else cis $S 5.61 Low "root's primary group is GID 0" "GID 0" "$F" "$_rg"; fi
    _sl=$(awk -F '\t' '$17=="yes" && $6=="yes" && $1!="sync" && $1!="shutdown" && $1!="halt" { print $1 "(" $4 ")" }' "$W/accounts.tsv" | head -8 | tr '\n' ' ')
    if [ -z "$_sl" ]; then cis $S 5.62 Medium "System accounts cannot log in (nologin shell)" "nologin / false" "$P" "none"; else cis $S 5.62 Medium "System accounts cannot log in (nologin shell)" "nologin / false" "$F" "$_sl"; fi
    _rp=""; _pth=$PATH_ORIG; case ":$_pth:" in *::*|*:.:*) _rp="empty or '.' entry" ;; esac
    _oi=$IFS; IFS=:; set -f; set -- $_pth; set +f; IFS=$_oi   # folder names can hold spaces
    for _d in "$@"; do [ -d "$_d" ] || continue; _m=$(fmode "$_d"); { mode_o_w "$_m" || [ "$(fowner "$_d")" != root ]; } && _rp="${_rp:+$_rp; }$_d ($_m $(fowner "$_d"))"; done
    if [ -z "$_rp" ]; then cis $S 5.63 Medium "root's PATH is safe (no '.', no writable directory)" "no '.', no group/other-writable directory" "$P" "OK"; else cis $S 5.63 Medium "root's PATH is safe (no '.', no writable directory)" "no '.', no group/other-writable directory" "$F" "$_rp"; fi
}

# ------------------------------------------------------------------ section 6
baseline_s6() {
    S=6
    if [ "$INIT" = systemd ]; then
        if [ "$JD_PERSIST" = yes ]; then cis $S 6.01 Low "Journal is stored persistently" "Storage=persistent (or /var/log/journal)" "$P" "Storage=$JD_STORAGE"; else cis $S 6.01 Low "Journal is stored persistently" "Storage=persistent (or /var/log/journal)" "$F" "Storage=$JD_STORAGE, logs lost at reboot"; fi
    else cis $S 6.01 Low "Journal is stored persistently" "Storage=persistent" "$NA" "no systemd"; fi
    if [ -n "$SYSLOG_D" ] || [ "$JD_PERSIST" = yes ]; then cis $S 6.02 Medium "A logging service is running (journald persistent or syslog)" "rsyslog / syslog-ng / journald" "$P" "${SYSLOG_D:-journald}"
    elif [ -n "$CONTAINER" ]; then cis $S 6.02 Medium "A logging service is running (journald persistent or syslog)" "rsyslog / syslog-ng / journald" "$NA" "container (stdout logging)"
    else cis $S 6.02 Medium "A logging service is running (journald persistent or syslog)" "rsyslog / syslog-ng / journald" "$F" "none"; fi
    _f=$(awk -F '\t' '$2=="yes" && $4!="" && $4 !~ /^not found/ { print $1 }' "$W/fwd.tsv" | head -3 | tr '\n' ' ')
    [ -n "$_f" ] || _f=$(awk -F '\t' '$2 ~ /SIEM/ && $3=="Running" { print $1 }' "$W/agents.tsv" | head -3 | tr '\n' ' ')
    if [ -n "$_f" ]; then cis $S 6.03 Medium "Logs are sent to a remote log host / SIEM" "remote syslog, journal-upload or SIEM agent" "$P" "$_f"; else cis $S 6.03 Medium "Logs are sent to a remote log host / SIEM" "remote syslog, journal-upload or SIEM agent" "$F" "no remote destination found"; fi
    if [ -z "$LOG_WORLD" ]; then cis $S 6.04 Low "Log files are not readable by all users" "no 'other' read access in /var/log" "$P" "OK"; else cis $S 6.04 Low "Log files are not readable by all users" "no 'other' read access in /var/log" "$F" "$(printf '%s' "$LOG_WORLD" | cut -d'|' -f1-5 | tr '|' ' ')"; fi
    if [ -r /etc/logrotate.conf ] || [ "$INIT" = systemd ]; then cis $S 6.05 Low "Log rotation is configured" "logrotate or journald limits" "$P" "$( [ -r /etc/logrotate.conf ] && echo logrotate || echo journald)"; else cis $S 6.05 Low "Log rotation is configured" "logrotate or journald limits" "$F" "none"; fi
    if [ -n "$CONTAINER" ]; then
        for _id in 6.10 6.11 6.12 6.13 6.14 6.15; do cis $S "$_id" Medium "auditd check" "-" "$NA" "container (kernel audit belongs to the host)"; done
    else
        if [ "$AUDIT_INST" = yes ]; then cis $S 6.10 Medium "auditd is installed" "auditd installed" "$P" "installed"; else cis $S 6.10 Medium "auditd is installed" "auditd installed" "$F" "not installed"; fi
        if [ "$AUDIT_ACTIVE" = yes ]; then cis $S 6.11 Medium "auditd is running" "running and enabled" "$P" "running"; else cis $S 6.11 Medium "auditd is running" "running and enabled" "$F" "not running"; fi
        if printf '%s' "$CMDLINE" | grep -qE '(^| )audit=1'; then cis $S 6.12 Low "Processes started before auditd are audited" "audit=1 on the kernel command line" "$P" "audit=1"; else cis $S 6.12 Low "Processes started before auditd are audited" "audit=1 on the kernel command line" "$F" "not set"; fi
        _bl=$(printf '%s' "$CMDLINE" | sed -n 's/.*audit_backlog_limit=\([0-9]*\).*/\1/p'); [ -n "$_bl" ] || _bl=$AUDIT_BACKLOG
        if [ "${_bl:-0}" -ge 8192 ] 2>/dev/null; then cis $S 6.13 Low "Audit backlog is large enough" "audit_backlog_limit >= 8192" "$P" "$_bl"; else cis $S 6.13 Low "Audit backlog is large enough" "audit_backlog_limit >= 8192" "$F" "${_bl:-default}"; fi
        if [ "$AUDIT_MAXACT" = keep_logs ] || [ "$AUDIT_MAXACT" = KEEP_LOGS ]; then cis $S 6.14 Low "Audit logs are not deleted automatically" "max_log_file_action = keep_logs" "$P" "$AUDIT_MAXACT"; elif [ "$AUDIT_INST" = yes ]; then cis $S 6.14 Low "Audit logs are not deleted automatically" "max_log_file_action = keep_logs" "$F" "${AUDIT_MAXACT:-default (rotate)}"; else cis $S 6.14 Low "Audit logs are not deleted automatically" "keep_logs" "$NA" "auditd not installed"; fi
        if [ "$AUDIT_IMMUTABLE" = yes ]; then cis $S 6.15 Low "Audit configuration is immutable" "-e 2" "$P" "-e 2"; elif [ "$AUDIT_INST" = yes ]; then cis $S 6.15 Low "Audit configuration is immutable" "-e 2" "$F" "not immutable"; else cis $S 6.15 Low "Audit configuration is immutable" "-e 2" "$NA" "auditd not installed"; fi
        _i=20
        while IFS="$TAB" read -r _a _uc _cov _rule _keys; do
            _i=$((_i+1)); _sev=Low
            case "$_a" in Identity*|Privilege*|Kernel*|Command*) _sev=Medium ;; esac
            det auditrules $S "$_a" "$([ "$_cov" = yes ] && echo "$_rule" || echo 'no rule')" "watch / syscall rule" "6.$_i"
            if [ "$_cov" = yes ]; then cis $S "6.$_i" "$_sev" "Audit rule: $_a" "audit rule present" "$P" "$_rule"
            elif [ "$AUDIT_INST" = yes ]; then cis $S "6.$_i" "$_sev" "Audit rule: $_a" "audit rule present" "$F" "no rule"
            else cis $S "6.$_i" "$_sev" "Audit rule: $_a" "audit rule present" "$F" "auditd not installed"; fi
        done < "$W/auditareas.tsv"
    fi
}

# ------------------------------------------------------------------ section 7
baseline_s7() {
    S=7
    chk_perm $S 7.01 Medium "/etc/passwd permissions" /etc/passwd 644 root root
    chk_perm $S 7.02 Medium "/etc/group permissions" /etc/group 644 root root
    chk_perm $S 7.03 High "/etc/shadow permissions" /etc/shadow 640 root "root shadow"
    chk_perm $S 7.04 High "/etc/gshadow permissions" /etc/gshadow 640 root "root shadow"
    chk_perm $S 7.05 Low "/etc/passwd- permissions" /etc/passwd- 644 root root
    chk_perm $S 7.06 Low "/etc/group- permissions" /etc/group- 644 root root
    chk_perm $S 7.07 Medium "/etc/shadow- permissions" /etc/shadow- 640 root "root shadow"
    chk_perm $S 7.08 Medium "/etc/gshadow- permissions" /etc/gshadow- 640 root "root shadow"
    if [ "$FS_SCANNED" = yes ]; then
        _ww=$(awk -F '\t' '$4 ~ /regular/ && $1 ~ /[2367]$/ && $5 !~ /^\/(tmp|var\/tmp|dev\/shm)\// { print $5 }' "$W/fsscan.tsv" | head -5 | tr '\n' ' ')
        _wwn=$(awk -F '\t' '$4 ~ /regular/ && $1 ~ /[2367]$/ && $5 !~ /^\/(tmp|var\/tmp|dev\/shm)\//' "$W/fsscan.tsv" | wc -l | tr -d ' ')
        if [ "$_wwn" = 0 ]; then cis $S 7.10 Medium "No world-writable files" "none" "$P" "none"; else cis $S 7.10 Medium "No world-writable files" "none" "$F" "$_wwn file(s): $_ww"; fi
        _ns=$(awk -F '\t' '$4 ~ /directory/ && $1 ~ /[2367]$/ && length($1) < 4 { print $5 } $4 ~ /directory/ && $1 ~ /[2367]$/ && length($1)==4 && substr($1,1,1) !~ /[1357]/ { print $5 }' "$W/fsscan.tsv" | head -5 | tr '\n' ' ')
        if [ -z "$_ns" ]; then cis $S 7.11 Medium "World-writable directories have the sticky bit" "sticky bit set" "$P" "OK"; else cis $S 7.11 Medium "World-writable directories have the sticky bit" "sticky bit set" "$F" "$_ns"; fi
        _un=$(wc -l < "$W/unowned.tsv" | tr -d ' ')
        if [ "$_un" = 0 ]; then cis $S 7.12 Low "No unowned files or directories" "none" "$P" "none"; else cis $S 7.12 Low "No unowned files or directories" "none" "$F" "$_un: $(head -3 "$W/unowned.tsv" | tr '\n' ' ')"; fi
        _su=$(awk -F '\t' '$6=="no" || $5 ~ /not owned/' "$W/suid.tsv" | wc -l | tr -d ' ')
        if [ "$_su" = 0 ]; then cis $S 7.13 Medium "SUID / SGID programs are all expected" "only known, packaged SUID/SGID files" "$P" "$(wc -l < "$W/suid.tsv" | tr -d ' ') known"; else cis $S 7.13 Medium "SUID / SGID programs are all expected" "only known, packaged SUID/SGID files" "$F" "$_su to review: $(awk -F '\t' '$6=="no" || $5 ~ /not owned/ { print $1 }' "$W/suid.tsv" | head -4 | tr '\n' ' ')"; fi
    else
        for _id in 7.10 7.11 7.12 7.13; do cis $S "$_id" Medium "File system scan check" "-" "$NA" "file system scan skipped (--quick)"; done
    fi
    _np=$(awk -F: '$2!="x" && $2!="*" && $2!="!" { print $1 }' /etc/passwd | head -5 | tr '\n' ' ')
    if [ -z "$_np" ]; then cis $S 7.20 High "All passwords are stored in /etc/shadow" "x in the password field of /etc/passwd" "$P" "OK"; else cis $S 7.20 High "All passwords are stored in /etc/shadow" "x in the password field of /etc/passwd" "$F" "$_np"; fi
    if [ "$SHADOW_OK" = 1 ]; then
        _ep=$(awk -F: '$2=="" { print $1 }' /etc/shadow | head -5 | tr '\n' ' ')
        if [ -z "$_ep" ]; then cis $S 7.21 High "No account has an empty password" "no empty password field in /etc/shadow" "$P" "none"; else cis $S 7.21 High "No account has an empty password" "no empty password field in /etc/shadow" "$F" "$_ep"; fi
    else cis $S 7.21 High "No account has an empty password" "no empty password field" "$NA" "/etc/shadow not readable (run as root)"; fi
    _mg=$(awk -F: 'NR==FNR { g[$3]=1; next } !($4 in g) { print $1 "(" $4 ")" }' /etc/group /etc/passwd | head -5 | tr '\n' ' ')
    if [ -z "$_mg" ]; then cis $S 7.22 Low "All primary groups exist in /etc/group" "every GID defined" "$P" "OK"; else cis $S 7.22 Low "All primary groups exist in /etc/group" "every GID defined" "$F" "$_mg"; fi
    for _x in "3;7.23;Medium;No duplicate UIDs;/etc/passwd" "3;7.24;Low;No duplicate GIDs;/etc/group" "1;7.25;Low;No duplicate user names;/etc/passwd" "1;7.26;Low;No duplicate group names;/etc/group"; do
        IFS=';' read -r _c _id _sev _n _f <<EOF
$_x
EOF
        _d=$(cut -d: -f"$_c" "$_f" | sort | uniq -d | head -5 | tr '\n' ' ')
        if [ -z "$_d" ]; then cis $S "$_id" "$_sev" "$_n" "unique" "$P" "OK"; else cis $S "$_id" "$_sev" "$_n" "unique" "$F" "duplicates: $_d"; fi
    done
    _u0=$(awk -F: '$3==0 && $1!="root" { print $1 }' /etc/passwd | tr '\n' ' ')
    if [ -z "$_u0" ]; then cis $S 7.27 High "Only root has UID 0" "root only" "$P" "root"; else cis $S 7.27 High "Only root has UID 0" "root only" "$F" "also: $_u0"; fi
    _hm=$(awk -F '\t' '$5!="OK" { print $1 ": " $5 }' "$W/homes.tsv" | head -4 | tr '\n' ';')
    if [ -z "$_hm" ]; then cis $S 7.28 Medium "Home directories exist, are owned by their user and mode 750 or stricter" "owner = user, mode <= 750" "$P" "OK"; else cis $S 7.28 Medium "Home directories exist, are owned by their user and mode 750 or stricter" "owner = user, mode <= 750" "$F" "$_hm"; fi
    _dw=$(awk -F '\t' '$6 ~ /writable/ { print $1 ": " $6 }' "$W/homes.tsv" | head -3 | tr '\n' ';')
    if [ -z "$_dw" ]; then cis $S 7.29 Medium "User dot files are not group or world writable" "no group/other write" "$P" "OK"; else cis $S 7.29 Medium "User dot files are not group or world writable" "no group/other write" "$F" "$_dw"; fi
    _dr=$(awk -F '\t' '$6 ~ /present/ { print $1 ": " $6 }' "$W/homes.tsv" | head -3 | tr '\n' ';')
    if [ -z "$_dr" ]; then cis $S 7.30 Medium "No .rhosts, .netrc, .forward or .shosts files" "none" "$P" "none"; else cis $S 7.30 Medium "No .rhosts, .netrc, .forward or .shosts files" "none" "$F" "$_dr"; fi
    _sg=$(awk -F: '$1=="shadow" { print $4 }' /etc/group)
    if [ -z "$_sg" ]; then cis $S 7.31 Low "The shadow group has no members" "empty" "$P" "empty"; else cis $S 7.31 Low "The shadow group has no members" "empty" "$F" "$_sg"; fi
}

run_baseline() {
    : > "$W/cis.tsv"
    baseline_s1; baseline_s2; baseline_s3; baseline_s4; baseline_s5; baseline_s6; baseline_s7
}
