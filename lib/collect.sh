# shellcheck shell=sh
# HardenAudit for Linux - read-only collectors. Nothing here changes the system.

osr() { [ -r /etc/os-release ] && awk -F= -v k="$1" '$1==k { v=$0; sub(/^[^=]*=/,"",v); gsub(/^["\047]|["\047]$/,"",v); print v; exit }' /etc/os-release; }

# ---------------------------------------------------------------- platform
detect_platform() {
    OS_ID=$(osr ID); OS_ID=${OS_ID:-unknown}
    OS_VER=$(osr VERSION_ID); OS_PRETTY=$(osr PRETTY_NAME); OS_PRETTY=${OS_PRETTY:-$(uname -s)}
    OS_LIKE=$(osr ID_LIKE); OS_NAME=$(osr NAME); OS_CODENAME=$(osr VERSION_CODENAME)
    KERNEL=$(uname -r); ARCH=$(uname -m)

    PKG=none
    if have dpkg-query; then PKG=dpkg; elif have rpm && rpm -qa >/dev/null 2>&1; then PKG=rpm
    elif have apk; then PKG=apk; elif have pacman; then PKG=pacman; fi
    UPD=none
    for _m in apt-get dnf yum zypper apk pacman; do have "$_m" && { UPD=$_m; break; }; done

    if [ -d /run/systemd/system ]; then INIT=systemd
    elif have rc-service && [ -d /run/openrc ]; then INIT=openrc
    else INIT=other; fi

    CONTAINER=""
    if have systemd-detect-virt; then _c=$(systemd-detect-virt -c 2>/dev/null); [ "$_c" != none ] && CONTAINER=$_c; fi
    if [ -z "$CONTAINER" ]; then
        if [ -f /.dockerenv ]; then CONTAINER=docker
        elif [ -f /run/.containerenv ]; then CONTAINER=podman
        elif grep -qaE 'docker|kubepods|containerd|lxc|libpod' /proc/1/cgroup 2>/dev/null; then CONTAINER=container; fi
    fi
    if [ "${ASSUME_HOST:-0}" = 1 ] && [ -n "$CONTAINER" ]; then err "Platform" "Container markers found ($CONTAINER) but --assume-host was given: audited as a host."; CONTAINER=""; fi
    VIRT=""
    if have systemd-detect-virt; then VIRT=$(systemd-detect-virt -v 2>/dev/null); fi
    [ -z "$VIRT" ] || [ "$VIRT" = none ] && VIRT=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
    [ -n "$VIRT" ] || VIRT="unknown"

    HOSTNAME_S=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname); HOSTNAME_S=${HOSTNAME_S%%.*}
    FQDN=$(hostname -f 2>/dev/null); [ -n "$FQDN" ] || FQDN=$HOSTNAME_S
    DNS_DOMAIN=${FQDN#"$HOSTNAME_S"}; DNS_DOMAIN=${DNS_DOMAIN#.}
    [ -n "$DNS_DOMAIN" ] || DNS_DOMAIN=$(awk '$1=="search"||$1=="domain"{print $2; exit}' /etc/resolv.conf 2>/dev/null)

    REALM=""; REALM_TYPE=""
    if have realm; then REALM=$(T 15 realm list --name-only 2>/dev/null | head -1); [ -n "$REALM" ] && REALM_TYPE="realmd"; fi
    if [ -z "$REALM" ] && [ -r /etc/sssd/sssd.conf ]; then REALM=$(cfg_val domains /etc/sssd/sssd.conf | cut -d, -f1); [ -n "$REALM" ] && REALM_TYPE="sssd"; fi
    if [ -z "$REALM" ] && have wbinfo; then REALM=$(T 10 wbinfo --own-domain 2>/dev/null); [ -n "$REALM" ] && REALM_TYPE="winbind"; fi
    if [ -z "$REALM" ] && [ -r /etc/krb5.conf ]; then REALM=$(cfg_val default_realm /etc/krb5.conf); [ -n "$REALM" ] && REALM_TYPE="Kerberos (krb5.conf)"; fi

    GRAPHICAL=0
    for _dm in gdm3 gdm lightdm sddm xdm lxdm slim; do
        if have "$_dm" || [ -e "/usr/sbin/$_dm" ] || [ -e "/etc/$_dm" ]; then GRAPHICAL=1; fi
    done
    [ "$INIT" = systemd ] && [ "$(systemctl get-default 2>/dev/null)" = graphical.target ] && GRAPHICAL=1
    if [ -n "$CONTAINER" ]; then ROLE="Container"; elif [ "$GRAPHICAL" = 1 ]; then ROLE="Workstation"; else ROLE="Server"; fi
    if [ -n "$REALM" ]; then ROLE_TEXT="$ROLE, joined to $REALM ($REALM_TYPE)"; DOMAIN_TXT=$REALM
    else ROLE_TEXT="$ROLE (no directory join detected)"; DOMAIN_TXT=${DNS_DOMAIN:-"Not joined"}; fi
}

# ---------------------------------------------------------------- processes
collect_procs() {
    # procs.tsv: 1 pid, 2 comm, 3 exe, 4 uid, 5 unit, 6 cmdline (raw, redacted later), 7 ppid, 8 rss KB,
    #            9 start (epoch), 10 exe deleted, 11 state, 12 in container, 13 kernel thread
    : > "$W/procs.tsv"
    _btime=$(awk '$1=="btime" { print $2 }' /proc/stat 2>/dev/null); _hz=$(getconf CLK_TCK 2>/dev/null); _hz=${_hz:-100}
    _pg=$(getconf PAGESIZE 2>/dev/null); _pg=${_pg:-4096}
    for _d in /proc/[0-9]*; do
        [ -r "$_d/stat" ] || continue
        _pid=${_d#/proc/}
        _comm=$(cat "$_d/comm" 2>/dev/null) || continue
        _exe=$(readlink "$_d/exe" 2>/dev/null); _del=no
        case "$_exe" in *" (deleted)") _exe=${_exe% (deleted)}; _del=yes ;; esac
        _st=$(awk -v bt="${_btime:-0}" -v hz="$_hz" -v pg="$_pg" '{ s=$0; sub(/^.*\) /,"",s); n=split(s,f," "); printf "%s\t%s\t%d\t%d", f[1], f[2], (n>=20 ? bt+f[20]/hz : 0), (n>=22 ? f[22]*pg/1024 : 0) }' "$_d/stat" 2>/dev/null)
        _uid=$(awk '/^Uid:/{print $2; exit}' "$_d/status" 2>/dev/null)
        _cg=$(cat "$_d/cgroup" 2>/dev/null)
        _unit=$(printf '%s\n' "$_cg" | sed -n 's#.*/\([^/]*\.service\).*#\1#p' | head -1)
        _ctr=no; case "$_cg" in *docker*|*containerd*|*kubepods*|*libpod*|*/lxc/*|*lxc.payload*|*machine.slice*) _ctr=yes ;; esac
        # arguments stay separated by \001 until redact_procs has masked the secrets
        _cmd=$(tr '\000\t\r\n' '\001   ' < "$_d/cmdline" 2>/dev/null | cut -c1-1500)
        _kt=no; [ -z "$_exe" ] && [ -z "$_cmd" ] && _kt=yes
        _state=$(printf '%s' "$_st" | cut -f1); _ppid=$(printf '%s' "$_st" | cut -f2); _start=$(printf '%s' "$_st" | cut -f3); _rss=$(printf '%s' "$_st" | cut -f4)
        rec "$W/procs.tsv" "$_pid" "$_comm" "$_exe" "$_uid" "$_unit" "$_cmd" "$_ppid" "$_rss" "$_start" "$_del" "$_state" "$_ctr" "$_kt"
    done
}

# ---------------------------------------------------------------- software
collect_packages() {
    : > "$W/pkgs.tsv"
    case "$PKG" in
        dpkg) dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n' 2>/dev/null |
                awk -F '\t' '$4 ~ /^[ih]i/ { n=$1; sub(/:.*/,"",n); print n "\t" $2 "\t" $3 "\t\tdpkg" }' >> "$W/pkgs.tsv" ;;
        rpm)  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\n' 2>/dev/null |
                awk -F '\t' -v sf="$AWK_STRFTIME" '{ d=""; if (sf=="yes" && $4 ~ /^[0-9]+$/) d=strftime("%Y-%m-%d",$4); print $1 "\t" $2 "\t" $3 "\t" d "\trpm" }' >> "$W/pkgs.tsv" ;;
        apk)  apk info -v 2>/dev/null | awk '{ s=$0; if (match(s, /-[0-9][^-]*-r[0-9]+$/)) print substr(s,1,RSTART-1) "\t" substr(s,RSTART+1) "\t\t\tapk" }' >> "$W/pkgs.tsv" ;;
        pacman) pacman -Q 2>/dev/null | awk '{ print $1 "\t" $2 "\t\t\tpacman" }' >> "$W/pkgs.tsv" ;;
        *) err "Software" "No supported package manager found (dpkg, rpm, apk, pacman)." ;;
    esac
    if have snap; then T 20 snap list 2>/dev/null | awk 'NR>1 { print $1 "\t" $2 "\t\t\tsnap" }' >> "$W/pkgs.tsv"; fi
    if have flatpak; then T 20 flatpak list --app --columns=application,version 2>/dev/null | awk -F '\t' '{ print $1 "\t" $2 "\t\t\tflatpak" }' >> "$W/pkgs.tsv"; fi
    sort -u -o "$W/pkgs.tsv" "$W/pkgs.tsv"
}

# ---------------------------------------------------------------- accounts
collect_accounts() {
    : > "$W/accounts.tsv"; : > "$W/admins.tsv"; : > "$W/sudoers.tsv"; : > "$W/sshkeys.tsv"; : > "$W/lastlog.tsv"
    SHADOW_OK=0; [ -r /etc/shadow ] && SHADOW_OK=1
    [ "$SHADOW_OK" = 1 ] || err "Accounts" "/etc/shadow not readable (run as root): password status and ageing unknown."

    # last logins: lastlog2 / lastlog (all users at once), then wtmp as fallback
    if have lastlog2; then T 30 lastlog2 2>/dev/null > "$W/lastlog.raw"
    elif have lastlog; then T 30 lastlog 2>/dev/null > "$W/lastlog.raw"; fi
    if [ -s "$W/lastlog.raw" ]; then
        awk 'NR>1 && $1!="" { if ($0 ~ /[Nn]ever logged in/) print $1 "\tnever"; else { d=""; for (i=NF-5;i<=NF;i++) d=d (d?" ":"") $i; print $1 "\t" d } }' "$W/lastlog.raw" |
        while IFS="$TAB" read -r _u _d; do
            if [ "$_d" = never ]; then rec "$W/lastlog.tsv" "$_u" "" ""
            else _e=$(epoch_of "$_d"); [ -n "$_e" ] && rec "$W/lastlog.tsv" "$_u" "$(date -d "@$_e" '+%Y-%m-%d %H:%M' 2>/dev/null)" "$_e"; fi
        done
        LASTLOG_SRC="lastlog"
    elif have last && [ -r /var/log/wtmp ]; then
        T 30 last -F -w -R 2>/dev/null | awk 'NF>=7 && $1!="reboot" && $1!="wtmp" && !seen[$1]++ { print $1 "\t" $3 " " $4 " " $5 " " $6 " " $7 }' |
        while IFS="$TAB" read -r _u _d; do _e=$(epoch_of "$_d"); [ -n "$_e" ] && rec "$W/lastlog.tsv" "$_u" "$(date -d "@$_e" '+%Y-%m-%d %H:%M' 2>/dev/null)" "$_e"; done
        LASTLOG_SRC="wtmp (last)"
    else
        LASTLOG_SRC=""
        err "Accounts" "No last-login source (lastlog, lastlog2, wtmp): inactivity cannot be assessed."
    fi

    # admin groups and sudoers rules
    ADMIN_GROUPS="sudo wheel"   # only used when the sudoers files cannot be read
    : > "$W/sudoers.lst"; : > "$W/sudoers.cfg"
    _sf=/etc/sudoers; [ -e "$_sf" ] || [ ! -r /usr/etc/sudoers ] || _sf=/usr/etc/sudoers   # vendor file (openSUSE)
    if [ -r "$_sf" ]; then
        sudoers_files "$_sf" 0
        while IFS= read -r _f; do
            sudoers_join "$_f" >> "$W/sudoers.cfg"
            sudoers_join "$_f" | awk -v f="$_f" '
                # ALL anywhere in the command list: "ALL, !/usr/bin/passwd" still gives root
                function allcmd(l,   n, h, i, m, c, j, r) {
                    n=split(l, h, / : /)
                    for (i=1;i<=n;i++) { r=h[i]; sub(/^[^=]*=/, "", r); gsub(/\([^)]*\)/, "", r); m=split(r, c, ",")
                        for (j=1;j<=m;j++) { gsub(/^ +| +$/, "", c[j]); while (c[j] ~ /^[A-Z_]+: */) sub(/^[A-Z_]+: */, "", c[j]); if (c[j]=="ALL") return "yes" } }
                    return "no" }
                /^(Defaults|Cmnd_Alias|User_Alias|Host_Alias|Runas_Alias|@include|#include)/ { next }
                { line=$0
                  gsub(/[ \t]+/, " ", line)   # rules are often written with tabs, which would split the record
                  sub(/ #([^0-9].*)?$/, "", line); sub(/ $/, "", line)
                  i=index(line,"="); if (i) { p=substr(line,1,i-1); gsub(/[ \t]*,[ \t]*/,",",p); line=p substr(line,i) }
                  p=line; gsub(/\\[ \t]/, "\001", p); sub(/[[:space:]].*/,"",p); gsub(/\001/, " ", p); np=(line ~ /NOPASSWD/) ? "yes" : "no"; all=allcmd(line)
                  print f "\t" p "\t" line "\t" np "\t" all }' >> "$W/sudoers.tsv"
        done < "$W/sudoers.lst"
        SUDOERS_OK=1
    else
        SUDOERS_OK=0
        [ -e /etc/sudoers ] && err "Accounts" "/etc/sudoers not readable (run as root): sudo rules not collected."
    fi
    sudo_admins

    # authorized keys file patterns from sshd (default .ssh/authorized_keys .ssh/authorized_keys2)
    _akf=$(sshget authorizedkeysfile); [ -n "$_akf" ] || _akf=".ssh/authorized_keys .ssh/authorized_keys2"

    while IFS=: read -r _n _x _uid _gid _gecos _home _shell || [ -n "$_n" ]; do   # the last line can lack its newline
        case "$_n" in ''|'#'*|'+'*) continue ;; esac
        _inter=yes
        case "$_shell" in ''|*/nologin|*/false|/bin/sync|/sbin/shutdown|/sbin/halt|/usr/sbin/nologin|*/git-shell) _inter=no ;; esac
        # password status
        _pst="Unknown"; _locked=""; _lchg=""; _max=""; _age=""; _lchgd=""
        if [ "$SHADOW_OK" = 1 ]; then
            _sh=$(awk -F: -v u="$_n" '$1==u { print $2 "\t" $3 "\t" $5; exit }' /etc/shadow)
            _hash=$(printf '%s' "$_sh" | cut -f1); _lchg=$(printf '%s' "$_sh" | cut -f2); _max=$(printf '%s' "$_sh" | cut -f3)
            case "$_hash" in
                '') _pst="Empty (no password)"; _locked=no ;;
                '!'|'!!'|'*'|'!*'|'*LK*'|'!!*') _pst="No password (locked)"; _locked=yes ;;
                '!'*) _pst="Set, locked"; _locked=yes ;;
                *) _pst="Set"; _locked=no ;;
            esac
            if [ -n "$_lchg" ] && [ "$_lchg" -gt 0 ] 2>/dev/null; then
                _age=$(( NOW_EPOCH / 86400 - _lchg )); _lchgd=$(date -u -d "@$(( _lchg * 86400 ))" '+%Y-%m-%d' 2>/dev/null)
            fi
        fi
        [ "$_x" = "" ] && _pst="Empty in /etc/passwd"
        # groups (supplementary + primary)
        _grps=$(awk -F: -v u="$_n" -v g="$_gid" '$3==g { pg=$1 } { n=split($4,m,","); for (i=1;i<=n;i++) if (m[i]==u) o=o (o?"|":"") $1 } END { if (pg!="") o=pg (o?"|"o:""); print o }' /etc/group 2>/dev/null)
        _adm=no; _via=""
        [ "$_uid" = 0 ] && { _adm=yes; _via="UID 0"; }
        if [ "$_uid" = 0 ]; then :
        elif [ "$SUDOERS_OK" = 1 ]; then
            # any group (or user) that a sudoers rule lets run every command as root
            _sv=$(awk -F '\t' -v u="$_n" -v id="$_uid" -v g="$_grps" '
                BEGIN { n=split(g, a, "|"); for (i=1;i<=n;i++) m[a[i]]=1 }
                $1=="group" && ($2 in m) && !s[$2]++ { o=o (o?", ":"") "group " $2 }
                $1=="user" && ($2==u || $2=="#" id) { r=1 }
                END { print o (r ? (o?", ":"") "sudoers rule" : "") }' "$W/sudo_admins.tsv")
            [ -n "$_sv" ] && { _adm=yes; _via="${_via:+$_via, }$_sv"; }
        else
            for _ag in $ADMIN_GROUPS; do case "|$_grps|" in *"|$_ag|"*) _adm=yes; _via="${_via:+$_via, }group $_ag" ;; esac; done
        fi
        [ "$_adm" = yes ] && rec "$W/admins.tsv" "$_n" "$_uid" "$_via" "$_inter"
        # last login
        _ll=""; _lle=""; _lld=""
        if [ -s "$W/lastlog.tsv" ]; then
            _ll=$(awk -F '\t' -v u="$_n" '$1==u { print $2 "\t" $3; exit }' "$W/lastlog.tsv")
            _lle=$(printf '%s' "$_ll" | cut -f2); _ll=$(printf '%s' "$_ll" | cut -f1)
            [ -n "$_lle" ] && _lld=$(days_since_epoch "$_lle")
        fi
        # SSH authorized keys
        _keys=0
        if [ -n "$_home" ] && [ -d "$_home" ]; then
            for _p in $_akf; do
                case "$_p" in /*) _kf=$(printf '%s' "$_p" | sed "s#%u#$_n#g; s#%h#$_home#g") ;; *) _kf="$_home/$(printf '%s' "$_p" | sed "s#%u#$_n#g")" ;; esac
                [ -f "$_kf" ] || continue
                _kc=$(grep -cvE '^[[:space:]]*(#|$)' "$_kf" 2>/dev/null); _kc=${_kc:-0}
                _keys=$(( _keys + _kc ))
                _st=$(fstat "$_kf"); _km=${_st%% *}; _ko=$(echo "$_st" | cut -d' ' -f2)
                _iss=""
                if mode_g_w "$_km" || mode_o_w "$_km"; then _iss="writable by group/others"; fi
                [ "$_ko" != "$_n" ] && [ "$_ko" != root ] && _iss="${_iss:+$_iss; }owned by $_ko"
                rec "$W/sshkeys.tsv" "$_n" "$_kf" "$_kc" "$_km" "$_ko" "$_iss"
            done
        fi
        _sys=no; [ "$_uid" -lt "${UID_MIN:-1000}" ] 2>/dev/null && [ "$_uid" != 0 ] && _sys=yes
        rec "$W/accounts.tsv" "$_n" "$_uid" "$_gid" "$_shell" "$_home" "$_inter" "$_pst" "$_locked" "$_adm" "$_ll" "$_lld" "$_lchgd" "$_age" "$_max" "$_grps" "$_keys" "$_sys"
    done < /etc/passwd
}

# sudoers_files FILE DEPTH: the file and the ones it includes, in order, one per line in sudoers.lst.
# As sudo does, names that end in ~ or contain a dot are ignored in an included folder.
sudoers_files() {
    [ -f "$1" ] && [ -r "$1" ] && [ "$2" -lt 8 ] || return 0
    grep -qxF -- "$1" "$W/sudoers.lst" && return 0
    printf '%s\n' "$1" >> "$W/sudoers.lst"
    sudoers_join "$1" | sed -n 's/^[@#]include\(dir\)\{0,1\}[[:space:]]\{1,\}"\{0,1\}\([^"]*[^"[:space:]]\).*/\1:\2/p' | while IFS= read -r _i; do
        _ip=${_i#*:}; case "$_ip" in *%h*) _ip=$(printf '%s' "$_ip" | sed "s/%h/$HOSTNAME_S/g") ;; esac
        case "$_ip" in /*) ;; *) _ip="${1%/*}/$_ip" ;; esac
        case "$_i" in
            dir:*) for _if in "$_ip"/*; do case "${_if##*/}" in *~|*.*) ;; *) ( sudoers_files "$_if" $(($2 + 1)) ) ;; esac; done ;;
            *) ( sudoers_files "$_ip" $(($2 + 1)) ) ;;
        esac
    done
}
# Logical lines of a sudoers file: continued lines joined, comments removed ("#1000 ALL=..." is a user ID).
sudoers_join() {
    awk '{ l=$0; while (l ~ /\\$/ && (getline nx) > 0) { sub(/\\$/, "", l); sub(/^[ \t]+/, "", nx); l=l " " nx }
           sub(/^[ \t]+/, "", l); if (l == "" || (l ~ /^#/ && l !~ /^#include/ && l !~ /^#[0-9]+[ \t,].*=/)) next; print l }' "$1" 2>/dev/null
}

# Users and groups that a sudoers rule lets run every command as root -> sudo_admins.tsv (user|group, name).
# User_Alias lists, "%#gid" and quoted names ("%domain admins") are resolved; rules limited to another
# account ("(postgres) ALL") do not make an administrator.
sudo_admins() {  # [GROUP_FILE]
    awk -F '\t' '
        function unq(s) { gsub(/"/, "", s); gsub(/\\ /, " ", s); return s }
        function add(t, d,   n, a, i) {
            sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t); if (t == "" || t ~ /^!/ || d > 6) return
            if (t in alias) { n=split(alias[t], a, ","); for (i=1;i<=n;i++) add(a[i], d+1); return }
            t=unq(t)
            if (t ~ /^%#/) { t=substr(t,3); if (t in gname) print "group\t" gname[t]; return }
            if (t ~ /^%/) { sub(/^%:?/, "", t); print "group\t" t; return }
            print "user\t" t }
        FILENAME==ARGV[1] { split($0, g, ":"); gname[g[3]]=g[1]; next }
        FILENAME==ARGV[2] {
            l=$0; while (l ~ /\\$/ && (getline nx) > 0) { sub(/\\$/, "", l); l=l " " nx }
            if (l !~ /^User_Alias[ \t]/) next
            sub(/^User_Alias[ \t]+/, "", l); n=split(l, d, ":")
            for (i=1;i<=n;i++) { k=d[i]; sub(/=.*/, "", k); gsub(/[ \t]/, "", k); v=d[i]; sub(/^[^=]*=/, "", v); if (k != "") alias[k]=v }
            next }
        $5=="yes" {
            r=$3; sub(/^[^=]*=[ \t]*/, "", r)
            if (r ~ /^\(/) { sub(/^\([ \t]*/, "", r); sub(/\).*/, "", r); sub(/:.*/, "", r); gsub(/[ \t]/, "", r); if (r != "" && ("," r ",") !~ /,(ALL|root|#0),/) next }
            # quoted names can hold spaces: read them from the rule itself
            p=$2; if ($3 ~ /^"/) { p=substr($3,2); sub(/".*/, "", p); p="\"" p "\"" }
            n=split(p, a, ","); for (i=1;i<=n;i++) add(a[i], 0) }' "${1:-/etc/group}" "$W/sudoers.cfg" "$W/sudoers.tsv" 2>/dev/null | awk '!s[$0]++' > "$W/sudo_admins.tsv"
}

# ---------------------------------------------------------------- SSH server (effective config)
collect_ssh() {
    : > "$W/sshd.tsv"; SSH_PRESENT=0; SSH_SRC=""
    _sshd=$(command -v sshd 2>/dev/null); [ -n "$_sshd" ] || for _p in /usr/sbin/sshd /sbin/sshd; do [ -x "$_p" ] && _sshd=$_p; done
    { [ -n "$_sshd" ] || [ -r /etc/ssh/sshd_config ]; } || return 0
    SSH_PRESENT=1
    if [ -n "$_sshd" ] && [ "$IS_ROOT" = 1 ] && T 20 "$_sshd" -T > "$W/sshd.raw" 2>/dev/null && [ -s "$W/sshd.raw" ]; then
        awk '{ k=tolower($1); $1=""; sub(/^ /,""); if (!(k in s)) { s[k]=1; print k "\t" $0 } }' "$W/sshd.raw" > "$W/sshd.tsv"
        SSH_SRC="sshd -T (effective configuration)"
    else
        # Approximation: drop-in files are read first (Include is at the top on current distributions), first value wins.
        _files=""
        for _f in /etc/ssh/sshd_config.d/*.conf; do [ -r "$_f" ] && _files="$_files $_f"; done
        cfg_cat $_files /etc/ssh/sshd_config | awk 'tolower($1)=="match" { exit } { k=tolower($1); if (k=="include") next; $1=""; sub(/^ /,""); if (!(k in s)) { s[k]=1; print k "\t" $0 } }' > "$W/sshd.cfg"
        # OpenSSH defaults for keys that are not set
        printf '%s\n' "permitrootlogin	prohibit-password" "passwordauthentication	yes" "permitemptypasswords	no" "pubkeyauthentication	yes" \
            "hostbasedauthentication	no" "ignorerhosts	yes" "x11forwarding	no" "maxauthtries	6" "logingracetime	120" "clientaliveinterval	0" \
            "clientalivecountmax	3" "loglevel	INFO" "permituserenvironment	no" "allowtcpforwarding	yes" "maxsessions	10" "maxstartups	10:30:100" \
            "usepam	no" "kbdinteractiveauthentication	yes" "banner	none" "gssapiauthentication	no" "authorizedkeysfile	.ssh/authorized_keys .ssh/authorized_keys2" > "$W/sshd.def"
        awk -F '\t' 'NR==FNR { s[$1]=1; print; next } !($1 in s)' "$W/sshd.cfg" "$W/sshd.def" > "$W/sshd.tsv"
        SSH_SRC="sshd_config files + OpenSSH defaults (approximate: run as root for sshd -T)"
        err "SSH" "Effective SSH configuration not available (sshd -T needs root); values read from the configuration files."
    fi
}
sshget() { [ -s "$W/sshd.tsv" ] && awk -F '\t' -v k="$1" '$1==k { print $2; exit }' "$W/sshd.tsv"; }

# ---------------------------------------------------------------- network listeners + firewall
collect_ports() {
    : > "$W/ports.raw"; : > "$W/sockmap.tsv"; : > "$W/ports.tsv"
    for _pf in tcp tcp6 udp udp6; do
        [ -r "/proc/net/$_pf" ] || continue
        awk -v proto="$_pf" '
        function hex(h,   i, c, v) { v=0; h=toupper(h); for (i=1;i<=length(h);i++) { c=index("0123456789ABCDEF", substr(h,i,1))-1; v=v*16+c } return v }
        function ip4(h) { return hex(substr(h,7,2)) "." hex(substr(h,5,2)) "." hex(substr(h,3,2)) "." hex(substr(h,1,2)) }
        function ip6(h,   w, i, g, o, b, allz) {
            o=""; for (w=0; w<4; w++) { b=substr(h, w*8+1, 8); g[w*2]=substr(b,7,2) substr(b,5,2); g[w*2+1]=substr(b,3,2) substr(b,1,2) }
            if (h ~ /^0+$/) return "::"
            if (h == "00000000000000000000000001000000") return "::1"
            if (substr(h,1,24) == "0000000000000000FFFF0000") return "::ffff:" ip4(substr(h,25,8))
            for (i=0;i<8;i++) { x=g[i]; sub(/^0+/,"",x); if (x=="") x="0"; o=o (i?":":"") tolower(x) } return o }
        NR>1 {
            split($2, l, ":"); split($3, r, ":"); st=$4; inode=$10
            tcp = (proto ~ /tcp/)
            if (tcp && st != "0A") next
            if (!tcp && (st != "07" || r[2] != "0000")) next
            a = (proto ~ /6/) ? ip6(l[1]) : ip4(l[1])
            print (tcp ? "TCP" : "UDP") "\t" a "\t" hex(l[2]) "\t" inode
        }' "/proc/net/$_pf" >> "$W/ports.raw"
    done
    # socket inode -> pid (other users' processes need root)
    for _d in /proc/[0-9]*; do
        ls -l "$_d/fd" 2>/dev/null | sed -n "s#.*socket:\[\([0-9]*\)\].*#\1	${_d#/proc/}#p"
    done >> "$W/sockmap.tsv"
    collect_firewall
    awk -F '\t' -v isroot="$IS_ROOT" -v fwp="$FW_PRODUCT" -v fwa="$FW_ACTIVE" -v fwd="$FW_DEFAULT_IN" -v fwe="$FW_EVAL" '
        # index of the first rule for this protocol / port / address and IP version (0 = none)
        function rule(pr, po, ad, fam,   i) {
            for (i=1;i<=nr3;i++) if (rp[i]==pr && po>=rl[i] && po<=rh[i] && (rf[i]=="" || rf[i]==fam) && (rd[i]=="" || rd[i]==ad || (rv[i]=="allow" && (ad=="0.0.0.0" || ad=="::")))) return i
            return 0 }
        FILENAME==ARGV[1] { if (!($1 in pid)) pid[$1]=$2; next }
        FILENAME==ARGV[2] { pn[$1]=$2; pe[$1]=$3; pu[$1]=$5; pc[$1]=$6; puid[$1]=$4; next }
        FILENAME==ARGV[3] { nr3++; rp[nr3]=$1; rl[nr3]=$2+0; rh[nr3]=$3+0; rv[nr3]=$4; rf[nr3]=$5; rd[nr3]=$6; rt[nr3]=$7; next }
        FILENAME==ARGV[4] { split($0, pw, ":"); un[pw[3]]=pw[1]; next }
        {
            k=$1 "|" $2 "|" $3; if (k in seen) next; seen[k]=1
            p=pid[$4]; a=$2
            expo = (a=="0.0.0.0" || a=="::") ? "All interfaces" : (a ~ /^127\./ || a=="::1" || a ~ /^::ffff:127\./) ? "Loopback only" : "Specific address"
            if (expo == "Loopback only") { fw="Not reachable from the network (loopback)"; reach="false" }
            else if (fwa != "yes") { fw="Reachable - no active host firewall"; reach="true" }
            else if (fwe != "yes") { fw="Host firewall active (" fwp "); rule set not evaluated per port"; reach="" }
            else {
                pr=tolower($1); po=$3+0; n4=n6=0
                v4=(a !~ /:/ || a=="::" || a ~ /^::ffff:/); v6=(a ~ /:/ && a !~ /^::ffff:/)
                if (v4) n4=rule(pr, po, a, 4); if (v6) n6=rule(pr, po, a, 6)
                hit=(n4 && rv[n4]=="allow") ? n4 : (n6 && rv[n6]=="allow") ? n6 : 0
                if (hit) { fw="Reachable - allowed by " fwp ": " rt[hit]; reach="true" }
                else if (fwd == "allow" && ((v4 && !n4) || (v6 && !n6))) { fw="Reachable - " fwp " default policy allows inbound"; reach="true" }
                else if (n4 || n6) { fw="Blocked - by " fwp " rule: " rt[n4 ? n4 : n6]; reach="false" }
                else { fw="Blocked - no " fwp " allow rule for this port (default " fwd ")"; reach="false" }
            }
            u=(p in puid) ? puid[p] : ""; user=(u in un) ? un[u] : u
            print $1 "\t" a "\t" $3 "\t" expo "\t" p "\t" (p in pn ? pn[p] : (p=="" ? (isroot ? "(process not visible)" : "(not visible: run as root)") : "")) "\t" pe[p] "\t" user "\t" pu[p] "\t" fw "\t" reach "\t" pc[p]
        }' "$W/sockmap.tsv" "$W/procs.tsv" "$W/fwallow.tsv" /etc/passwd "$W/ports.raw" 2>/dev/null |
        sort -t "$TAB" -k1,1 -k3,3n > "$W/ports.tsv"
    [ "$IS_ROOT" = 1 ] || err "Open ports" "Processes of other users are not visible without root: some listeners have no process name."
}

# firewalld helpers: ports of a service definition ("tcp<TAB>80"), one evaluated rule ("80" or "8000-8100")
fwd_service() {
    for _dd in /etc/firewalld/services /usr/lib/firewalld/services; do
        [ -r "$_dd/$1.xml" ] || continue
        sed -n 's/.*<port[^>]*protocol="\([a-z]*\)"[^>]*port="\([0-9-]*\)".*/\1	\2/p; t
                s/.*<port[^>]*port="\([0-9-]*\)"[^>]*protocol="\([a-z]*\)".*/\2	\1/p' "$_dd/$1.xml"
        return 0
    done
}
fwd_port() { rec "$W/fwallow.tsv" "$1" "${2%%-*}" "${2##*-}" "$3" "$4" "" "$5"; }   # proto ports verdict ip-version text

# ufw_ports APPS RULES : "ufw status" lines (or /etc/ufw/user.rules tuples) -> evaluated rules, in order.
# "22/tcp  ALLOW IN  Anywhere", "80,443/tcp", "6000:6007/tcp", "Nginx Full (v6)", "10.0.0.5 22/tcp", "Anywhere".
# LIMIT accepts the connection (rate limited). A DENY for one source only does not close the port.
ufw_ports() {
    awk -v OFS='\t' '
        function out(pr, lo, hi) {
            if (pr=="" || pr=="any") { print "tcp", lo, hi, verdict, fam, dest, text; print "udp", lo, hi, verdict, fam, dest, text }
            else if (pr=="tcp" || pr=="udp") print pr, lo, hi, verdict, fam, dest, text }
        function ports(list, pr,   n, a, i, r) {
            if (list=="any" || list=="Anywhere") { out(pr, 0, 65535); return }
            n=split(list, a, ","); for (i=1;i<=n;i++) if (a[i] ~ /^[0-9]+(:[0-9]+)?$/) { split(a[i], r, ":"); out(pr, r[1], (r[2]=="" ? r[1] : r[2])) } }
        function target(t,   n, a, i, p) {
            n=split(t, a, "|"); for (i=1;i<=n;i++) { split(a[i], p, "/"); ports(p[1], p[2]) } }
        FILENAME==ARGV[1] { i=index($0, "\t"); app[substr($0,1,i-1)]=substr($0,i+1); next }
        {
            text=$0; gsub(/[ \t]+/, " ", text); sub(/ $/, "", text); dest=""; fam=""
            if ($0 ~ /^(route:)?(allow|limit|deny|reject)(_log|_log-all)? [a-z]+ [0-9a-z:,]+ /) {   # tuple
                if ($1 ~ /^route:/ || $0 !~ / in(_[^ ]+)?( |$)/) next
                fam=($4 ~ /:/ || $6 ~ /:/) ? 6 : 4; verdict=($1 ~ /^(allow|limit)/) ? "allow" : "deny"
                if (verdict=="deny" && ($6 !~ /^(0\.0\.0\.0\/0|::\/0)$/ || $0 ~ / in_[^ ]+/)) next
                if ($4 !~ /^(0\.0\.0\.0\/0|::\/0)$/) { dest=$4; if (dest ~ /\//) dest="" }
                ports($3, $2); next }
            if (!match($0, /[ \t]+(ALLOW|DENY|REJECT|LIMIT)( (IN|OUT|FWD))?([ \t]+|$)/)) next
            t=substr($0, 1, RSTART-1); act=substr($0, RSTART, RLENGTH); from=substr($0, RSTART+RLENGTH)
            if (act ~ /OUT|FWD/) next
            sub(/[ \t]*#.*$/, "", from); gsub(/^[ \t]+|[ \t]+$/, "", from); gsub(/^[ \t]+|[ \t]+$/, "", t)
            verdict=(act ~ /ALLOW|LIMIT/) ? "allow" : "deny"
            fam=(t ~ /\(v6\)/ || from ~ /\(v6\)/ || from ~ /^[0-9a-fA-F]*:[0-9a-fA-F:]*(\/| |$)/) ? 6 : 4
            sub(/ \(v6\)/, "", t); sub(/ \(v6\)/, "", from)
            onif=(t ~ / on [^ ]+$/); sub(/ on [^ ]+$/, "", t)
            if (verdict=="deny" && (onif || from !~ /^Anywhere$/)) next
            if (t in app) { target(app[t]); next }
            n=split(t, w, " ")                       # "10.0.0.5 22/tcp": rule for one local address
            if (n==2 && w[1] ~ /[.:]/ && w[1] !~ /^[0-9]+:[0-9]+/) { if (w[1] !~ /\//) dest=w[1]; target(w[2]); next }
            if (n==1 && w[1] ~ /^[0-9.]+\.[0-9.]+$/) { dest=w[1]; ports("any", "any"); next }
            target(t)
        }' "$1" "$2"
}

collect_firewall() {
    # fwallow.tsv, in evaluation order: proto, first port, last port, allow|deny, IP version (4, 6, empty = both),
    # destination address (empty = any), rule text
    : > "$W/fwrules.tsv"; : > "$W/fwallow.tsv"; : > "$W/fwprod.tsv"
    FW_PRODUCT=""; FW_ACTIVE=no; FW_DEFAULT_IN=unknown; FW_EVAL=no; FW_COUNT=0
    # ufw
    if have ufw || [ -r /etc/ufw/ufw.conf ]; then
        _st=""
        if [ "$IS_ROOT" = 1 ] && have ufw; then T 20 ufw status verbose > "$W/ufw.raw" 2>/dev/null; _st=$(awk -F': ' '/^Status:/{print $2; exit}' "$W/ufw.raw"); fi
        [ -n "$_st" ] || { [ "$(cfg_val ENABLED /etc/ufw/ufw.conf)" = yes ] && _st=active || _st=inactive; }
        _def=$(awk '/^Default:/{ if ($0 ~ /deny \(incoming\)|reject \(incoming\)/) print "deny"; else if ($0 ~ /allow \(incoming\)/) print "allow"; exit }' "$W/ufw.raw" 2>/dev/null)
        [ -n "$_def" ] || case "$(cfg_val DEFAULT_INPUT_POLICY /etc/default/ufw)" in DROP|REJECT) _def=deny ;; ACCEPT) _def=allow ;; *) _def=unknown ;; esac
        rec "$W/fwprod.tsv" "ufw" "$_st" "$_def"
        if [ "$_st" = active ]; then
            FW_PRODUCT=ufw; FW_ACTIVE=yes; FW_DEFAULT_IN=$_def; FW_EVAL=yes
            # rules: from "ufw status" when root, else /etc/ufw/user.rules tuples
            if [ -s "$W/ufw.raw" ]; then
                awk '/^--/{r=1; next} r && NF { print }' "$W/ufw.raw" > "$W/ufw.rules"
            else
                sed -n 's/^### tuple ### //p' /etc/ufw/user.rules /etc/ufw/user6.rules 2>/dev/null > "$W/ufw.rules"
            fi
            while IFS= read -r _r; do rec "$W/fwrules.tsv" ufw "$_r"; done < "$W/ufw.rules"
            # app profiles -> ports
            cat /etc/ufw/applications.d/* 2>/dev/null | awk '/^\[/{ n=$0; gsub(/^\[|\]$/,"",n); next } /^ports=/{ sub(/^ports=/,""); print n "\t" $0 }' > "$W/ufw.apps"
            ufw_ports "$W/ufw.apps" "$W/ufw.rules" >> "$W/fwallow.tsv"
        fi
    fi
    # firewalld
    if have firewall-cmd || [ -d /etc/firewalld ]; then
        _st=inactive; svc_active firewalld && _st=active
        rec "$W/fwprod.tsv" "firewalld" "$_st" "deny"
        if [ "$_st" = active ] && [ -z "$FW_PRODUCT" ]; then
            FW_PRODUCT=firewalld; FW_ACTIVE=yes; FW_DEFAULT_IN=deny
            if have firewall-cmd && T 20 firewall-cmd --list-all > "$W/fwd.raw" 2>/dev/null; then
                FW_EVAL=yes
                _tgt=$(awk -F': ' '/^[[:space:]]*target:/{print $2; exit}' "$W/fwd.raw"); [ "$_tgt" = ACCEPT ] && FW_DEFAULT_IN=allow
                while IFS= read -r _r; do rec "$W/fwrules.tsv" firewalld "$_r"; done < "$W/fwd.raw"
                # rich rules first (firewalld evaluates its deny rules before the allow rules), then services and ports
                for _v in deny allow; do
                    grep -E '^[[:space:]]*rule ' "$W/fwd.raw" | while IFS= read -r _r; do
                        _vd=""; case "$_r" in *" accept"*) _vd=allow ;; *" reject"*|*" drop"*) case "$_r" in *"source "*) ;; *) _vd=deny ;; esac ;; esac
                        [ "$_vd" = "$_v" ] || continue
                        _fm=""; case "$_r" in *'family="ipv4"'*) _fm=4 ;; *'family="ipv6"'*) _fm=6 ;; esac
                        _tx=$(printf '%s' "$_r" | sed 's/^[[:space:]]*//')
                        _sv=$(printf '%s' "$_r" | sed -n 's/.*service name="\([^"]*\)".*/\1/p')
                        if [ -n "$_sv" ]; then fwd_service "$_sv" | while IFS="$TAB" read -r _pr _po; do fwd_port "$_pr" "$_po" "$_vd" "$_fm" "$_tx"; done; fi
                        _po=$(printf '%s' "$_r" | sed -n 's/.* port port="\([0-9-]*\)".*/\1/p'); _pr=$(printf '%s' "$_r" | sed -n 's/.* port port="[^"]*" protocol="\([a-z]*\)".*/\1/p')
                        [ -n "$_po" ] && [ -n "$_pr" ] && fwd_port "$_pr" "$_po" "$_vd" "$_fm" "$_tx"
                    done
                done
                for _sv in $(awk -F': ' '/^[[:space:]]*services:/{print $2; exit}' "$W/fwd.raw"); do
                    fwd_service "$_sv" | while IFS="$TAB" read -r _pr _po; do fwd_port "$_pr" "$_po" allow "" "service $_sv"; done
                done
                for _p in $(awk -F': ' '/^[[:space:]]*ports:/{print $2; exit}' "$W/fwd.raw"); do fwd_port "${_p#*/}" "${_p%%/*}" allow "" "port $_p"; done
            fi
        fi
    fi
    # nftables / iptables (raw rule sets)
    if have nft && [ "$IS_ROOT" = 1 ] && T 20 nft list ruleset > "$W/nft.raw" 2>/dev/null && [ -s "$W/nft.raw" ]; then
        _pol=$(awk '/hook input/ { if ($0 ~ /policy drop/) d=1 } END { print d ? "deny" : "allow" }' "$W/nft.raw")
        _cnt=$(grep -cE '^[[:space:]]+(ip|ip6|tcp|udp|ct|iif|meta|counter|accept|drop|reject|jump)' "$W/nft.raw")
        # An input chain without any rule and with policy accept filters nothing (usual on Docker hosts,
        # where iptables-nft creates it): it is not an active firewall.
        _hasin=$(grep -c 'hook input' "$W/nft.raw")
        _inr=$(awk '/hook input/ { c=1; next } c && /^[[:space:]]*}/ { c=0; next } c && NF && $1 !~ /^#/ { n++ } END { print n+0 }' "$W/nft.raw")
        _nfa=no; [ "$_hasin" -gt 0 ] && { [ "$_inr" -gt 0 ] || [ "$_pol" = deny ]; } && _nfa=yes
        rec "$W/fwprod.tsv" "nftables" "$(if [ $_nfa = yes ]; then echo active; elif [ "$_hasin" -gt 0 ]; then echo 'input chain without rules'; else echo 'no input chain'; fi)" "$_pol"
        awk '/hook input/,/^[[:space:]]*}/' "$W/nft.raw" | head -200 | while IFS= read -r _r; do rec "$W/fwrules.tsv" nftables "$_r"; done
        if [ -z "$FW_PRODUCT" ] && [ $_nfa = yes ]; then FW_PRODUCT=nftables; FW_ACTIVE=yes; FW_DEFAULT_IN=$_pol; fi
    fi
    if have iptables && [ "$IS_ROOT" = 1 ] && T 20 iptables -S INPUT > "$W/ipt.raw" 2>/dev/null; then
        _pol=$(awk '$1=="-P" && $2=="INPUT" { print ($3=="ACCEPT") ? "allow" : "deny" }' "$W/ipt.raw")
        tail -1 "$W/ipt.raw" | grep -qE '^-A INPUT -j (DROP|REJECT)' && _pol=deny
        _cnt=$(grep -c '^-A' "$W/ipt.raw")
        rec "$W/fwprod.tsv" "iptables" "$([ "$_cnt" -gt 0 ] || [ "$_pol" = deny ] && echo active || echo 'no rules')" "$_pol"
        while IFS= read -r _r; do rec "$W/fwrules.tsv" iptables "$_r"; done < "$W/ipt.raw"
        if [ -z "$FW_PRODUCT" ] && { [ "$_cnt" -gt 0 ] || [ "$_pol" = deny ]; }; then FW_PRODUCT=iptables; FW_ACTIVE=yes; FW_DEFAULT_IN=$_pol; fi
    fi
    [ "$IS_ROOT" = 1 ] || err "Firewall" "nftables / iptables rule sets need root: only ufw / firewalld state was read."
    FW_COUNT=$(awk -F '\t' '$2=="active"' "$W/fwprod.tsv" | wc -l | tr -d ' ')
}

# ---------------------------------------------------------------- updates
collect_updates() {
    : > "$W/pending.tsv"; : > "$W/updhist.tsv"
    UPD_CHECK="no"; UPD_PENDING=""; UPD_SECURITY=""; UPD_SEC_KNOWN=no; UPD_INDEX_AGE=""; UPD_LAST=""; UPD_LAST_DAYS=""
    REBOOT_REQ=no; REBOOT_WHY=""; AUTO_UPD="Not configured"; AUTO_UPD_OK=no
    case "$UPD" in
        apt-get)
            if T 120 apt-get -s -o Debug::NoLocking=1 dist-upgrade > "$W/apt.raw" 2>/dev/null; then
                UPD_CHECK=yes; UPD_SEC_KNOWN=yes
                awk '/^Inst / { n=$2; cur=""; if ($3 ~ /^\[/) { cur=$3; gsub(/[\[\]]/,"",cur) } s=$0; sub(/^[^(]*\(/,"",s); split(s, a, " "); nv=a[1]; repo=s; sub(/^[^ ]* /,"",repo); sub(/\)[^)]*$/,"",repo); sec=(repo ~ /-security|Debian-Security|security\./) ? "yes" : "no"; print n "\t" cur "\t" nv "\t" sec "\t" repo }' "$W/apt.raw" > "$W/pending.tsv"
            else err "Updates" "apt-get simulation failed: pending updates unknown."; fi
            _newest=$(ls -t /var/lib/apt/lists/*Release 2>/dev/null | head -1)
            [ -n "$_newest" ] && UPD_INDEX_AGE=$(days_since_epoch "$(stat -c %Y "$_newest")")
            # history from dpkg.log (current + rotated)
            { cat /var/log/dpkg.log /var/log/dpkg.log.1 2>/dev/null; for _g in /var/log/dpkg.log.*.gz; do [ -r "$_g" ] && gzip -dc "$_g" 2>/dev/null; done; } |
                awk '$3=="install" || $3=="upgrade" || $3=="remove" { k=$1 "\t" $3; c[k]++ } END { for (k in c) print k "\t" c[k] }' | sort -r > "$W/updhist.tsv"
            UPD_LAST=$(awk -F '\t' '$2=="upgrade" { print $1; exit }' "$W/updhist.tsv")
            [ -n "$UPD_LAST" ] || UPD_LAST=$(awk -F '\t' '{ print $1; exit }' "$W/updhist.tsv")
            if [ -f /var/run/reboot-required ]; then REBOOT_REQ=yes; REBOOT_WHY="/var/run/reboot-required$( [ -r /var/run/reboot-required.pkgs ] && printf ' (%s)' "$(tr '\n' ' ' < /var/run/reboot-required.pkgs | cut -c1-200)")"; fi
            if pkg_installed unattended-upgrades; then
                if cfg_cat /etc/apt/apt.conf.d/* | grep -qE 'APT::Periodic::Unattended-Upgrade[[:space:]]+"(1|[1-9][0-9]*)"'; then AUTO_UPD="unattended-upgrades (enabled)"; AUTO_UPD_OK=yes
                else AUTO_UPD="unattended-upgrades installed, not enabled in APT::Periodic"; fi
            fi ;;
        dnf|yum)
            T 180 "$UPD" -C -q check-update > "$W/dnf.raw" 2>/dev/null; _rc=$?
            if [ "$_rc" = 0 ] || [ "$_rc" = 100 ]; then
                UPD_CHECK=yes
                _advrows() { grep -qE '\.(x86_64|noarch|aarch64|i[3-6]86|ppc64le|s390x)([[:space:]]|$)' "$1" 2>/dev/null; }
                : > "$W/dnfsec.raw"
                # dnf 4 / dnf 5 / yum 3 spellings
                for _a in "updateinfo list --security" "advisory list --security" "updateinfo list security"; do
                    T 120 "$UPD" -C -q $_a > "$W/dnfsec.raw" 2>/dev/null && break; : > "$W/dnfsec.raw"
                done
                # An empty list means "no security update" only when the repositories publish advisories at all
                if _advrows "$W/dnfsec.raw"; then UPD_SEC_KNOWN=yes
                else
                    for _a in "updateinfo list --all" "advisory list --all" "updateinfo list all"; do
                        T 120 "$UPD" -C -q $_a > "$W/dnfall.raw" 2>/dev/null && _advrows "$W/dnfall.raw" && { UPD_SEC_KNOWN=yes; break; }
                    done
                    [ "$UPD_SEC_KNOWN" = yes ] || err "Updates" "The $UPD repositories publish no (cached) security advisories: security updates cannot be told apart."
                fi
                awk 'NF>=3 && $1 !~ /^(Obsoleting|Last|Security:)/ && $1 ~ /\./ { n=$1; sub(/\.[^.]*$/,"",n); print n "\t\t" $2 "\t\t" $3 }' "$W/dnf.raw" > "$W/pending.tmp"
                awk 'NR==FNR { for (i=1;i<=NF;i++) if ($i ~ /\.(x86_64|noarch|aarch64|i686|ppc64le|s390x)$/) { p=$i; sub(/-[^-]+-[^-]+$/,"",p); s[p]=1 } next } { split($0, f, "\t"); print f[1] "\t" f[2] "\t" f[3] "\t" ((f[1] in s) ? "yes" : "no") "\t" f[5] }' "$W/dnfsec.raw" "$W/pending.tmp" > "$W/pending.tsv"
            else err "Updates" "$UPD check-update (cache only) failed: metadata not cached or repository error. Pending updates unknown."; fi
            _c=$(ls -td /var/cache/dnf/* /var/cache/yum/* /var/cache/libdnf5/* 2>/dev/null | head -1); [ -n "$_c" ] && UPD_INDEX_AGE=$(days_since_epoch "$(stat -c %Y "$_c")")
            rpm_history
            if have needs-restarting; then T 60 needs-restarting -r >/dev/null 2>&1; [ $? = 1 ] && { REBOOT_REQ=yes; REBOOT_WHY="needs-restarting -r"; }; fi
            for _t in dnf-automatic-install.timer dnf-automatic.timer dnf5-automatic.timer; do
                if svc_enabled "$_t"; then
                    if [ "$_t" = dnf-automatic-install.timer ] || cfg_val apply_updates /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf | grep -qiE '^(yes|true|1)'; then AUTO_UPD="dnf-automatic (installs updates)"; AUTO_UPD_OK=yes
                    else AUTO_UPD="dnf-automatic (download / notify only)"; fi
                fi
            done
            svc_enabled yum-cron && { AUTO_UPD="yum-cron"; AUTO_UPD_OK=yes; } ;;
        zypper)
            if T 180 zypper -n --no-refresh -q list-updates > "$W/zyp.raw" 2>/dev/null; then
                UPD_CHECK=yes; UPD_SEC_KNOWN=yes
                T 120 zypper -n --no-refresh -q list-patches --category security > "$W/zypsec.raw" 2>/dev/null
                awk -F '|' 'NF>=5 && $1 ~ /v/ { gsub(/ /,"",$3); gsub(/^ +| +$/,"",$4); gsub(/^ +| +$/,"",$5); print $3 "\t" $4 "\t" $5 "\tunknown\t" $2 }' "$W/zyp.raw" > "$W/pending.tsv"
                UPD_SECURITY=$(grep -c '| security' "$W/zypsec.raw" 2>/dev/null)
            else err "Updates" "zypper list-updates failed."; fi
            rpm_history ;;
        apk)
            if T 60 apk version -l '<' > "$W/apk.raw" 2>/dev/null; then
                UPD_CHECK=yes
                awk 'NR>1 && $2=="<" { s=$1; if (match(s, /-[0-9][^-]*-r[0-9]+$/)) print substr(s,1,RSTART-1) "\t" substr(s,RSTART+1) "\t" $3 "\tunknown\t" }' "$W/apk.raw" > "$W/pending.tsv"
                [ -n "$(ls /var/cache/apk/APKINDEX* 2>/dev/null)" ] || [ -n "$(ls /lib/apk/db/../../var/cache/apk 2>/dev/null)" ] || err "Updates" "No cached apk index (run 'apk update' first): pending updates may be incomplete."
            fi
            _i=$(ls -t /var/cache/apk/APKINDEX* 2>/dev/null | head -1); [ -n "$_i" ] && UPD_INDEX_AGE=$(days_since_epoch "$(stat -c %Y "$_i")")
            [ -f /lib/apk/db/installed ] && UPD_LAST=$(date -d "@$(stat -c %Y /lib/apk/db/installed)" +%Y-%m-%d 2>/dev/null) ;;
        pacman)
            if pacman -Qu > "$W/pac.raw" 2>/dev/null || [ -f "$W/pac.raw" ]; then UPD_CHECK=yes
                awk '{ print $1 "\t" $2 "\t" $4 "\tunknown\t" }' "$W/pac.raw" > "$W/pending.tsv"; fi
            [ -r /var/log/pacman.log ] && awk '/\[ALPM\] (upgraded|installed|removed)/ { d=substr($1,2,10); a=$3; c[d "\t" a]++ } END { for (k in c) print k "\t" c[k] }' /var/log/pacman.log | sort -r > "$W/updhist.tsv"
            UPD_LAST=$(awk -F '\t' '{ print $1; exit }' "$W/updhist.tsv") ;;
        *) err "Updates" "No supported package manager for update checks." ;;
    esac
    [ "$UPD_CHECK" = yes ] && UPD_PENDING=$(wc -l < "$W/pending.tsv" | tr -d ' ')
    [ "$UPD_SEC_KNOWN" = yes ] && [ -z "$UPD_SECURITY" ] && UPD_SECURITY=$(awk -F '\t' '$4=="yes"' "$W/pending.tsv" | wc -l | tr -d ' ')
    if [ -n "$UPD_LAST" ]; then _e=$(epoch_of "$UPD_LAST"); [ -n "$_e" ] && UPD_LAST_DAYS=$(days_since_epoch "$_e"); fi

    # running kernel vs newest installed kernel (not meaningful in containers)
    KERNEL_NEWEST=""
    if [ -z "$CONTAINER" ]; then
        kernel_newest /boot /lib/modules
        if [ -n "$KERNEL_NEWEST" ] && [ "$KERNEL_NEWEST" != "$KERNEL" ]; then
            REBOOT_REQ=yes; REBOOT_WHY="${REBOOT_WHY:+$REBOOT_WHY; }running kernel $KERNEL, newest installed $KERNEL_NEWEST"
        fi
    fi
}
# KERNEL_NEWEST = newest installed kernel release. Alpine and Arch name the image after the flavour
# (vmlinuz-lts, vmlinuz-linux): there, an update replaces the modules of the running kernel, so a reboot
# is pending only when /lib/modules/<running kernel> is gone.
kernel_newest() {  # BOOT_DIR MODULES_DIR
    KERNEL_NEWEST=$(ls "$1"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | grep -v rescue | grep '^[0-9]' | sort -V 2>/dev/null | tail -1)
    [ -z "$KERNEL_NEWEST" ] || return 0
    if [ -d "$2/$KERNEL" ]; then KERNEL_NEWEST=$KERNEL
    elif ls "$1"/vmlinuz-* >/dev/null 2>&1; then KERNEL_NEWEST=$(ls "$2" 2>/dev/null | grep '^[0-9]' | sort -V 2>/dev/null | tail -1); fi
}
rpm_history() {
    rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | awk -v sf="$AWK_STRFTIME" 'sf=="yes" { c[strftime("%Y-%m-%d",$1)]++ } END { for (d in c) print d "\tinstall / update\t" c[d] }' | sort -r > "$W/updhist.tsv"
    UPD_LAST=$(awk -F '\t' '{ print $1; exit }' "$W/updhist.tsv")
    if [ -z "$UPD_LAST" ]; then _l=$(rpm -qa --last 2>/dev/null | head -1 | sed 's/^[^ ]* *//'); [ -n "$_l" ] && UPD_LAST=$(date -d "$_l" +%Y-%m-%d 2>/dev/null); fi
}

# ---------------------------------------------------------------- time synchronisation
collect_time() {
    : > "$W/time.tsv"; TIME_SVC=""; TIME_SYNC=unknown; TIME_SERVERS=""
    for _s in chronyd chrony systemd-timesyncd ntpd ntp ntpsec openntpd; do svc_active "$_s" && { TIME_SVC=$_s; break; }; done
    if have timedatectl && [ "$INIT" = systemd ]; then
        _v=$(T 10 timedatectl show -p NTPSynchronized --value 2>/dev/null); [ -n "$_v" ] && TIME_SYNC=$_v
        T 10 timedatectl status 2>/dev/null | sed 's/^ *//' | awk -F': ' 'NF==2' | while IFS= read -r _l; do rec "$W/time.tsv" "${_l%%: *}" "${_l#*: }"; done
    fi
    if have chronyc; then
        T 10 chronyc -n tracking > "$W/chrony.raw" 2>/dev/null && {
            grep -q 'Leap status *: Normal' "$W/chrony.raw" && TIME_SYNC=yes
            awk -F' : ' 'NF==2 { gsub(/ +$/,"",$1); print "chrony " $1 "\t" $2 }' "$W/chrony.raw" >> "$W/time.tsv"; }
    elif have ntpq; then
        T 10 ntpq -pn 2>/dev/null | grep -q '^\*' && TIME_SYNC=yes
    fi
    TIME_SERVERS=$( { cfg_cat /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/sources.d/*.sources /etc/ntp.conf /etc/ntpsec/ntp.conf 2>/dev/null | awk '$1=="server"||$1=="pool"||$1=="peer" { print $2 }';
                      cfg_last NTP /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf | tr ' ' '\n'; } | awk 'NF && !s[$0]++' | head -8 | tr '\n' ' ')
    [ -n "$TIME_SERVERS" ] || { [ "$TIME_SVC" = systemd-timesyncd ] && TIME_SERVERS="(distribution default)"; }
}

# ---------------------------------------------------------------- shares and permissions
collect_shares() {
    : > "$W/smb.tsv"; : > "$W/nfs.tsv"
    SMB_CONF=/etc/samba/smb.conf; SMB_GLOBAL_GUEST=""
    if [ -r "$SMB_CONF" ]; then
        if have testparm; then T 20 testparm -s "$SMB_CONF" > "$W/smb.raw" 2>/dev/null; fi
        [ -s "$W/smb.raw" ] || cp "$SMB_CONF" "$W/smb.raw" 2>/dev/null
        SMB_GLOBAL_GUEST=$(awk 'tolower($0) ~ /^[ \t]*\[global\]/{g=1;next} /^\[/{g=0} g && tolower($0) ~ /map to guest/ { sub(/.*=[ \t]*/,""); print; exit }' "$W/smb.raw")
        awk -v mg="$SMB_GLOBAL_GUEST" '
            function flush() { if (tolower(n) == "global") { gw=wr; gg=guest; gv=vu; gb=br } else if (n != "") print n "\t" path "\t" (wr ? "yes" : "no") "\t" (guest ? "yes" : "no") "\t" vu "\t" (br ? "yes" : "no") "\t" (n ~ /\$$/ || n=="printers" || n=="print$" ? "yes" : "no") }
            BEGIN { gb=1; br=1 }
            /^[ \t]*[#;]/ { next }
            /^[ \t]*\[/ { flush(); n=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",n); path=""; wr=gw+0; guest=gg+0; vu=gv; br=gb; next }   # [global] gives the defaults of the shares
            { l=tolower($0); v=$0; sub(/^[^=]*=[ \t]*/,"",v); gsub(/[ \t]+$/,"",v)
              if (l ~ /^[ \t]*path[ \t]*=/) path=v
              if (l ~ /^[ \t]*(writable|writeable|write ok)[ \t]*=/) wr=(tolower(v) ~ /^(yes|true|1)/)
              if (l ~ /^[ \t]*read only[ \t]*=/) wr=(tolower(v) ~ /^(no|false|0)/)
              if (l ~ /^[ \t]*(guest ok|public)[ \t]*=/) guest=(tolower(v) ~ /^(yes|true|1)/)
              if (l ~ /^[ \t]*valid users[ \t]*=/) vu=v
              if (l ~ /^[ \t]*browseable[ \t]*=[ \t]*(no|false|0)/) br=0 }
            END { flush() }' "$W/smb.raw" > "$W/smb.tsv"
    fi
    for _e in /etc/exports /etc/exports.d/*.exports; do
        [ -r "$_e" ] || continue
        awk -v f="$_e" '{ l=$0; while (l ~ /\\$/ && (getline nx) > 0) { sub(/\\$/, " ", l); l=l nx } sub(/#.*/, "", l); sub(/^[ \t]+/, "", l); if (l == "") next
              if (l ~ /^"/) { l=substr(l, 2); i=index(l, "\""); if (!i) next; p=substr(l, 1, i-1); l=substr(l, i+1) } else { p=l; sub(/[ \t].*/, "", p); l=substr(l, length(p)+1) }
              gsub(/\\040/, " ", p); n=split(l, t, /[ \t]+/); def=""; k=0
              for (i=1;i<=n;i++) { if (t[i] == "") continue; if (t[i] ~ /^-/) { def=substr(t[i], 2); continue } cl[++k]=t[i] }
              if (!k) cl[k=1]="*"     # a path without client is exported to every host
              for (i=1;i<=k;i++) { c=cl[i]; o=def; if (match(c, /\(.*\)/)) { o=o (o != "" ? "," : "") substr(c, RSTART+1, RLENGTH-2); c=substr(c, 1, RSTART-1) } if (c=="") c="*"
              any=(c=="*" || c ~ /^0\.0\.0\.0(\/0|$)/ || c ~ /^::\/0/)
              risk=""; if (o ~ /no_root_squash/) risk="no_root_squash"; if (any) risk=risk (risk?"; ":"") "exported to any host"; if (o ~ /(^|,)rw(,|$)/ && (any || c ~ /\*/)) risk=risk (risk?"; ":"") "read-write to a wildcard"; if (o ~ /insecure(,|$)/) risk=risk (risk?"; ":"") "insecure (unprivileged ports)"
              print p "\t" c "\t" o "\t" risk "\t" f } }' "$_e" >> "$W/nfs.tsv"
    done
}

fs_find() {
    # fs_find MOUNTPOINT EXPRESSION...: find on one file system, without the pseudo file systems and
    # without the image layers of the container engines (their programs are not those of the host).
    _fm=$1; shift
    T "$FS_TIMEOUT" find "$_fm" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \
        -o -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/containerd -o -path '/var/lib/rancher/*/agent/containerd' \) -prune -o "$@"
}

suid_list() {
    # suid_list SCAN_FILE: SUID / SGID regular files of the whole scan (mode, owner, group, path).
    awk -F '\t' '$4 ~ /regular/ && ($1 ~ /^[2-7][0-7][0-7][0-7]$/) { print $1 "\t" $2 "\t" $3 "\t" $5 }' "$1"
}

collect_fsscan() {
    : > "$W/fsscan.raw"; : > "$W/fsscan.tsv"; : > "$W/unowned.tsv"; : > "$W/suid.tsv"; FS_SCANNED=no
    [ "$QUICK" = 1 ] && { err "Permissions" "Quick mode: file system scan (world-writable, SUID/SGID, unowned files) skipped."; return 0; }
    have find || { err "Permissions" "find (findutils) is not installed: file system scan (world-writable, SUID/SGID, unowned files) skipped."; return 0; }
    # /proc/mounts writes a space in a folder name as \040
    awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|overlay)$/ { print $2 }' /proc/mounts 2>/dev/null | awk '!s[$0]++' | grep -vE '^/(proc|sys|dev|run|snap|var/lib/(docker|containers|containerd))(/|$)' | sed 's/\\040/ /g; s/\\011/	/g; s/\\134/\\/g' > "$W/mounts.lst"
    [ -s "$W/mounts.lst" ] || echo / > "$W/mounts.lst"
    say "Scanning file systems: $(tr '\n' ' ' < "$W/mounts.lst")"
    while IFS= read -r _mp; do
        fs_find "$_mp" ! -type l \( -perm -0002 -o -perm -4000 -o -perm -2000 \) -exec stat -c '%a	%U	%G	%F	%n' {} + 2>/dev/null >> "$W/fsscan.raw"
        [ $? = 124 ] && err "Permissions" "File system scan of $_mp stopped after ${FS_TIMEOUT}s: results are partial."
        if find / -maxdepth 0 -nouser >/dev/null 2>&1; then
            fs_find "$_mp" \( -nouser -o -nogroup \) -print 2>/dev/null | head -500 >> "$W/unowned.tsv"
        fi
    done < "$W/mounts.lst"
    # the same folder can be mounted twice (bind mounts)
    awk '!s[$0]++' "$W/fsscan.raw" > "$W/fsscan.uniq" && mv "$W/fsscan.uniq" "$W/fsscan.raw"
    head -n 20000 "$W/fsscan.raw" > "$W/fsscan.tsv"
    _fsn=$(wc -l < "$W/fsscan.raw" | tr -d ' ')
    [ "$_fsn" -gt 20000 ] && err "Permissions" "$_fsn world-writable, SUID or SGID entries found: the world-writable list is limited to the first 20,000 entries (SUID / SGID programs are all kept)."
    FS_SCANNED=yes
    # SUID / SGID with owning package, from the full scan: thousands of world-writable files must not
    # push a SUID program out of the list.
    : > "$W/suid.tsv"
    suid_list "$W/fsscan.raw" > "$W/suid.raw"
    _fsn=$(wc -l < "$W/suid.raw" | tr -d ' ')
    [ "$_fsn" -gt 1000 ] && err "Permissions" "$_fsn SUID / SGID programs found: only the first 1,000 are listed."
    head -n 1000 "$W/suid.raw" |
    while IFS="$TAB" read -r _m _o _g _p; do
        _own=""
        # merged /usr: the package database may register /bin/x for /usr/bin/x (and the reverse)
        case "$_p" in /usr/bin/*|/usr/sbin/*|/usr/lib/*) _alt=${_p#/usr} ;; /bin/*|/sbin/*|/lib/*) _alt=/usr$_p ;; *) _alt="" ;; esac
        for _try in "$_p" $_alt; do
        [ -n "$_own" ] && break
        case "$PKG" in
            dpkg) _own=$(dpkg -S "$_try" 2>/dev/null | head -1 | cut -d: -f1) ;;
            rpm) _own=$(rpm -qf "$_try" 2>/dev/null | grep -v 'not owned' | head -1) ;;
            apk) _own=$(apk info --who-owns "$_try" 2>/dev/null | sed -n 's/.* owned by //p' | head -1) ;;
            pacman) _own=$(pacman -Qoq "$_try" 2>/dev/null | head -1) ;;
        esac
        done
        _b=${_p##*/}
        case "$_b" in
            passwd|chsh|chfn|gpasswd|newgrp|su|sudo|sudoedit|sudo.ws|sudo-rs|su-rs|mount|umount|fusermount|fusermount3|pkexec|ping|ping6|at|crontab|ssh-keysign|dbus-daemon-launch-helper|polkit-agent-helper-1|unix_chkpwd|pam_timestamp_check|Xorg.wrap|chage|expiry|wall|write|write.ul|bsd-write|ssh-agent|mount.nfs|mount.cifs|newuidmap|newgidmap|snap-confine|userhelper|staprun|traceroute6.iputils|utempter|dotlockfile|sg|lppasswd|locate|mlocate|plocate|chrome-sandbox|vmware-user-suid-wrapper|Xorg|pppd|ntfs-3g|mount.ecryptfs_private|usernetctl|grub2-set-bootflag|krb5_child|ldap_child|proxy_child|selinux_child|cockpit-session|exim4|sendmail|postdrop|postqueue|lockdev|netreport|ksu|suexec|sm-notify|mount.smb3|dmcrypt-get-device|camel-lock-helper-1.2|ssh-keysign.real|busybox|bbsuid|doas|pam_extrausers_chkpwd|mail-lock|mail-unlock|mail-touchlock|groupmems|mlock|lockfile) _known=yes ;;
            *) _known=no ;;
        esac
        rec "$W/suid.tsv" "$_p" "$_m" "$_o" "$_g" "${_own:-(not owned by a package)}" "$_known"
    done
}

collect_perms() {
    : > "$W/sensitive.tsv"; : > "$W/wexec.tsv"; : > "$W/homes.tsv"
    # path | max mode | allowed owners | allowed groups | severity-if-weak
    while IFS='|' read -r _p _max _ow _gr _sev; do
        for _f in $_p; do
            [ -e "$_f" ] || continue
            _st=$(fstat "$_f"); _m=${_st%% *}; _o=$(echo "$_st" | cut -d' ' -f2); _g=$(echo "$_st" | cut -d' ' -f3)
            _iss=""
            mode_within "$_m" "$_max" || _iss="mode $_m exceeds $_max"
            case " $_ow " in *" $_o "*) ;; *) _iss="${_iss:+$_iss; }owner $_o" ;; esac
            case " $_gr " in *" $_g "*|*" * "*) ;; *) _iss="${_iss:+$_iss; }group $_g" ;; esac
            # "dangerous" = writable by others / group not root, or secrets readable by others
            _dang=no
            if mode_o_w "$_m"; then _dang=yes; fi
            if mode_g_w "$_m" && [ "$_g" != root ]; then _dang=yes; fi
            case "$_f" in */shadow|*/gshadow|*/shadow-|*/gshadow-|*/sudoers|*/ssh_host_*_key) mode_o_r "$_m" && _dang=yes ;; esac
            [ "$_o" != root ] && _dang=yes
            rec "$W/sensitive.tsv" "$_f" "$_m" "$_o" "$_g" "$_max" "${_iss:-OK}" "$_dang" "$_sev"
        done
    done <<'EOF'
/etc/passwd|644|root|root *|Medium
/etc/group|644|root|root *|Medium
/etc/shadow|640|root|root shadow|High
/etc/gshadow|640|root|root shadow|High
/etc/passwd-|644|root|root *|Low
/etc/group-|644|root|root *|Low
/etc/shadow-|640|root|root shadow|Medium
/etc/gshadow-|640|root|root shadow|Medium
/etc/sudoers|440|root|root|High
/etc/ssh/sshd_config|600|root|root|Medium
/etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key|640|root|root ssh_keys|High
/etc/crontab|600|root|root|Medium
/boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg|600|root|root|Medium
/root|700|root|root|Medium
/etc/security/opasswd|600|root|root|Low
EOF
    # executable locations writable by non-root: PATH directories, unit files and their binaries, cron, init scripts
    _wcheck() {  # path context
        [ -e "$1" ] || return 0
        _st=$(fstat "$1"); _m=${_st%% *}; _o=$(echo "$_st" | cut -d' ' -f2); _g=$(echo "$_st" | cut -d' ' -f3)
        _i=""
        mode_o_w "$_m" && _i="writable by all users"
        mode_g_w "$_m" && [ "$_g" != root ] && _i="${_i:+$_i; }writable by group $_g"
        [ "$_o" != root ] && _i="${_i:+$_i; }owned by $_o"
        [ -n "$_i" ] && rec "$W/wexec.tsv" "$1" "$2" "$_m" "$_o" "$_g" "$_i"
        return 0
    }
    printf '%s\n' "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH_ORIG" | tr ':' '\n' | awk '$0 != "" && !s[$0]++' | while IFS= read -r _d; do
        case "$_d" in /*) _wcheck "$_d" "PATH directory" ;; *) rec "$W/wexec.tsv" "$_d" "PATH directory" "" "" "" "relative entry in PATH" ;; esac
    done
    for _d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
        [ -d "$_d" ] || continue
        _wcheck "$_d" "systemd unit directory"
        for _u in "$_d"/*.service "$_d"/*.timer; do [ -f "$_u" ] && _wcheck "$_u" "systemd unit file"; done
    done
    if [ "$INIT" = systemd ]; then
        systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | head -200 | while read -r _u; do
            _x=$(systemctl show -p ExecStart --value "$_u" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1)
            [ -n "$_x" ] && { _wcheck "$_x" "binary of $_u"; _wcheck "$(dirname "$_x")" "folder of the binary of $_u"; }
        done
    fi
    for _c in /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly /etc/cron.hourly/* /etc/cron.daily /etc/cron.daily/* /etc/cron.weekly /etc/cron.weekly/* /etc/cron.monthly /etc/cron.monthly/* /etc/init.d /etc/init.d/* /etc/rc.local /etc/profile /etc/profile.d /etc/profile.d/* /etc/ld.so.preload /etc/ld.so.conf.d; do
        [ -e "$_c" ] && _wcheck "$_c" "cron / init / login script"
    done
    for _cs in /var/spool/cron/crontabs/root /var/spool/cron/root; do
        [ -r "$_cs" ] && sed -e '/^#/d' -e '/^$/d' "$_cs" | awk '{ for (i=6;i<=NF;i++) if ($i ~ /^\//) { print $i; break } }' | while read -r _x; do _wcheck "$_x" "command in root crontab"; _wcheck "$(dirname "$_x")" "folder of a command in root crontab"; done
    done
    # home directories of interactive accounts
    awk -F '\t' '$6=="yes" && $5 != "" && $5 != "/" { print $1 "\t" $5 }' "$W/accounts.tsv" | while IFS="$TAB" read -r _u _h; do
        if [ ! -d "$_h" ]; then rec "$W/homes.tsv" "$_u" "$_h" "" "" "home directory missing"; continue; fi
        _st=$(fstat "$_h"); _m=${_st%% *}; _o=$(echo "$_st" | cut -d' ' -f2)
        _i=""; mode_within "$_m" 750 || _i="mode $_m (more open than 750)"
        [ "$_o" != "$_u" ] && _i="${_i:+$_i; }owned by $_o"
        _dot=""
        for _df in "$_h"/.[!.]*; do
            [ -f "$_df" ] || continue
            case "${_df##*/}" in .forward|.rhosts|.netrc|.shosts) _dot="${_dot:+$_dot, }${_df##*/} present" ;; esac
            _dm=$(fmode "$_df"); { mode_g_w "$_dm" || mode_o_w "$_dm"; } && _dot="${_dot:+$_dot, }${_df##*/} writable by group/others"
        done
        rec "$W/homes.tsv" "$_u" "$_h" "$_m" "$_o" "${_i:-OK}" "$_dot"
    done
}

# ---------------------------------------------------------------- logging and detection
collect_logging() {
    : > "$W/agents.tsv"; : > "$W/fwd.tsv"; : > "$W/logfiles.tsv"; : > "$W/auditareas.tsv"; : > "$W/coverage.tsv"; : > "$W/secrets.tsv"
    # journald
    _jc="/usr/lib/systemd/journald.conf /etc/systemd/journald.conf /usr/lib/systemd/journald.conf.d/*.conf /run/systemd/journald.conf.d/*.conf /etc/systemd/journald.conf.d/*.conf"
    JD_STORAGE=$(cfg_last Storage $_jc); JD_STORAGE=${JD_STORAGE:-auto}
    JD_PERSIST=no
    case "$JD_STORAGE" in persistent) JD_PERSIST=yes ;; auto) [ -d /var/log/journal ] && JD_PERSIST=yes ;; esac
    [ "$INIT" = systemd ] || JD_PERSIST=n/a
    JD_MAXUSE=$(cfg_last SystemMaxUse $_jc)
    JD_FWD_SYSLOG=$(cfg_last ForwardToSyslog $_jc)
    # syslog daemon
    SYSLOG_D=""
    for _s in rsyslogd syslog-ng syslogd; do proc_running "$_s" && { SYSLOG_D=$_s; break; }; done
    [ -n "$SYSLOG_D" ] || for _s in rsyslog syslog-ng; do svc_active "$_s" && { SYSLOG_D=$_s; break; }; done

    # remote destinations
    _rs=$(cfg_cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf | grep -vE '^\$' | grep -oE '(@@?\(?[^ ]*\)?[A-Za-z0-9._:-]+[a-zA-Z0-9]|[Tt]arget="[^"]+")' | sed 's/[Tt]arget=//; s/"//g' | awk '!s[$0]++' | head -5 | tr '\n' ' ')
    [ -n "$_rs" ] && rec "$W/fwd.tsv" "rsyslog" "$(proc_running rsyslogd && echo yes || echo no)" "/etc/rsyslog.conf, /etc/rsyslog.d" "$_rs" "Remote target configured"
    _sn=$(cfg_cat /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf | grep -oE '(network|syslog|tcp|udp|tcp6|udp6)\([[:space:]]*"[^"]+"' | sed 's/.*"\(.*\)"/\1/' | awk '!s[$0]++' | head -5 | tr '\n' ' ')
    [ -n "$_sn" ] && rec "$W/fwd.tsv" "syslog-ng" "$(proc_running syslog-ng && echo yes || echo no)" "/etc/syslog-ng" "$_sn" "Remote destination configured"
    _ju=$(cfg_last URL /etc/systemd/journal-upload.conf /etc/systemd/journal-upload.conf.d/*.conf)
    [ -n "$_ju" ] && rec "$W/fwd.tsv" "systemd-journal-upload" "$(svc_active systemd-journal-upload && echo yes || echo no)" "/etc/systemd/journal-upload.conf" "$_ju" "Upload URL configured"

    # security agents (EDR / AV / HIDS / forwarders): Product|Role|process regex|path
    while IFS=';' read -r _prod _role _re _path; do
        [ -n "$_prod" ] || continue
        _run=no; proc_running "$_re" && _run=yes
        if [ "$_run" = no ] && awk -F '\t' -v p="$_path" 'p!="" && index($3,p)==1 { f=1 } END { exit !f }' "$W/procs.tsv" 2>/dev/null; then _run=yes; fi
        _inst=no; [ -n "$_path" ] && [ -e "$_path" ] && _inst=yes
        [ "$_run" = yes ] && _inst=yes
        [ "$_inst" = yes ] && rec "$W/agents.tsv" "$_prod" "$_role" "$([ "$_run" = yes ] && echo Running || echo 'Installed, not running')" "$_path"
    done <<'EOF'
CrowdStrike Falcon;EDR / AV;falcon-sensor|falcond;/opt/CrowdStrike
SentinelOne;EDR / AV;s1-agent|s1-orchestrator|sentinelone-agent;/opt/sentinelone
Microsoft Defender for Endpoint;EDR / AV;wdavdaemon;/opt/microsoft/mdatp
Trend Micro Deep Security / Vision One;EDR / AV;ds_agent;/opt/ds_agent
Sophos Protection for Linux;EDR / AV;sophos_threat_d|sophos_threat_detector|mcsrouter;/opt/sophos-spl
Sophos Anti-Virus (legacy);EDR / AV;savd;/opt/sophos-av
ESET Server Security;EDR / AV;oaeventd|esets_daemon;/opt/eset
Kaspersky Endpoint Security;EDR / AV;kesl|wdserver;/opt/kaspersky
Bitdefender GravityZone;EDR / AV;bdsecd;/opt/bitdefender-security-tools
Trellix / McAfee ENS;EDR / AV;mfetpd|isecav|isectpd;/opt/isec
VMware Carbon Black;EDR / AV;cbagentd|cbdaemon;/opt/carbonblack
Palo Alto Cortex XDR;EDR / AV;pmd|traps_pmd|cortex-xdr;/opt/traps
Cybereason;EDR / AV;cybereason-sensor|crsvc;/opt/cybereason
Elastic Defend;EDR / AV;elastic-endpoint;/opt/Elastic/Endpoint
Cisco Secure Endpoint;EDR / AV;ampdaemon;/opt/cisco/amp
Check Point Harmony Endpoint;EDR / AV;cpda;/opt/CPda
ClamAV;Anti-malware (scanner);clamd|clamav-daemon;/etc/clamav
Wazuh / OSSEC agent;HIDS / SIEM agent;wazuh-agentd|ossec-agentd;/var/ossec
osquery;Telemetry;osqueryd;/opt/osquery
Falco;Runtime detection;falco;/etc/falco
auditd;Kernel audit;auditd;
Splunk Universal Forwarder;Log forwarder / SIEM;splunkd;/opt/splunkforwarder
Elastic Agent;Log forwarder / SIEM;elastic-agent;/opt/Elastic/Agent
Filebeat;Log forwarder / SIEM;filebeat;/etc/filebeat
Auditbeat;Log forwarder / SIEM;auditbeat;/etc/auditbeat
Fluent Bit;Log forwarder / SIEM;fluent-bit|td-agent-bit;/etc/fluent-bit
Fluentd / td-agent;Log forwarder / SIEM;fluentd|td-agent;/etc/td-agent
NXLog;Log forwarder / SIEM;nxlog;/etc/nxlog
Vector;Log forwarder / SIEM;vector;/etc/vector
Datadog Agent;Log forwarder / SIEM;agent|datadog-agent;/opt/datadog-agent
OpenTelemetry Collector;Log forwarder / SIEM;otelcol|otelcol-contrib;/etc/otelcol
Grafana Alloy / Promtail;Log forwarder / SIEM;alloy|promtail;/etc/alloy
Azure Monitor Agent;Log forwarder / SIEM;mdsd|amacoreagent;/opt/microsoft/azuremonitoragent
Qualys Cloud Agent;Vulnerability agent;qualys-cloud-agent;/usr/local/qualys
EOF
    # agent forwarding configuration + plain-text secrets (key names only, values never stored)
    _fwdcfg() {  # agent file destination-regex
        [ -r "$2" ] || return 0
        _dst=$(grep -vE '^[[:space:]]*#' "$2" 2>/dev/null | grep -oiE "$3" | sed -E 's/^[^:=]*[:=][[:space:]]*//; s/<address>//; s/[]["'"'"' ]//g' | awk 'NF && !s[$0]++' | head -4 | tr '\n' ' ')
        rec "$W/fwd.tsv" "$1" "$(awk -F '\t' -v a="$1" '$1==a && $3=="Running" { f=1 } END { print f ? "yes" : "no" }' "$W/agents.tsv")" "$2" "${_dst:-not found in this file}" "Parsed"
    }
    _fwdcfg "Filebeat" /etc/filebeat/filebeat.yml 'hosts:[[:space:]]*.*'
    _fwdcfg "Auditbeat" /etc/auditbeat/auditbeat.yml 'hosts:[[:space:]]*.*'
    _fwdcfg "Splunk Universal Forwarder" /opt/splunkforwarder/etc/system/local/outputs.conf 'server[[:space:]]*=.*'
    _fwdcfg "Wazuh / OSSEC agent" /var/ossec/etc/ossec.conf '<address>[^<]*'
    _fwdcfg "Fluent Bit" /etc/fluent-bit/fluent-bit.conf '^[[:space:]]*host[[:space:]]+.*'
    _fwdcfg "NXLog" /etc/nxlog/nxlog.conf '^[[:space:]]*host[[:space:]]+.*'
    for _f in /etc/filebeat/filebeat.yml /etc/auditbeat/auditbeat.yml /etc/metricbeat/metricbeat.yml /opt/splunkforwarder/etc/system/local/outputs.conf /opt/splunkforwarder/etc/system/local/deploymentclient.conf \
              /etc/fluent-bit/fluent-bit.conf /etc/td-agent/td-agent.conf /etc/nxlog/nxlog.conf /etc/vector/vector.toml /etc/vector/vector.yaml /etc/datadog-agent/datadog.yaml \
              /etc/otelcol/config.yaml /etc/otelcol-contrib/config.yaml /etc/alloy/config.alloy /etc/promtail/config.yml /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/elastic-agent/elastic-agent.yml /opt/Elastic/Agent/elastic-agent.yml; do
        [ -r "$_f" ] || continue
        grep -vE '^[[:space:]]*(#|;|//)' "$_f" 2>/dev/null | grep -oiE '^[[:space:]]*"?(password|passwd|pass|api_key|apikey|api-key|token|secret|sslpassword|http_passwd|shared_secret|pwd)"?[[:space:]]*[:=][[:space:]]*[^[:space:]#]+' |
            awk -v f="$_f" '{ k=$0; v=$0; sub(/[:=].*/,"",k); gsub(/[" \t]/,"",k); sub(/^[^:=]*[:=][ \t]*/,"",v); gsub(/"|'"'"'/,"",v)
                if (v=="" || v ~ /^\$|^\$\{|^<|^\$7\$|^\$1\$|^\*+$|^(null|none|~)$/) next; print f "\t" k }' >> "$W/secrets.tsv"
    done
    [ -r /var/ossec/etc/authd.pass ] && rec "$W/secrets.tsv" /var/ossec/etc/authd.pass "agent enrollment password file"

    # auditd
    AUDIT_INST=no; AUDIT_ACTIVE=no; AUDIT_IMMUTABLE=no; AUDIT_BACKLOG=""; AUDIT_RULES_SRC=""
    { have auditctl || have auditd || [ -x /sbin/auditd ]; } && AUDIT_INST=yes
    svc_active auditd && AUDIT_ACTIVE=yes
    : > "$W/audit.rules"
    if [ "$IS_ROOT" = 1 ] && have auditctl; then
        T 10 auditctl -l > "$W/audit.rules" 2>/dev/null
        grep -qi 'no rules' "$W/audit.rules" && : > "$W/audit.rules"
        _s=$(T 10 auditctl -s 2>/dev/null); AUDIT_BACKLOG=$(echo "$_s" | awk '$1=="backlog_limit"{print $2}')
        echo "$_s" | grep -q '^enabled 2' && AUDIT_IMMUTABLE=yes
        [ -s "$W/audit.rules" ] && AUDIT_RULES_SRC="auditctl -l (loaded rules)"
    fi
    if [ ! -s "$W/audit.rules" ]; then
        cfg_cat /etc/audit/rules.d/*.rules /etc/audit/audit.rules > "$W/audit.rules"
        [ -s "$W/audit.rules" ] && AUDIT_RULES_SRC="rule files (/etc/audit/rules.d)"
        grep -qE '^-e[[:space:]]+2' "$W/audit.rules" && AUDIT_IMMUTABLE=yes
    fi
    AUDIT_RULES=$(grep -cE '^-[aw]' "$W/audit.rules" 2>/dev/null); AUDIT_RULES=${AUDIT_RULES:-0}
    AUDIT_MAXACT=$(cfg_val max_log_file_action /etc/audit/auditd.conf)
    # key areas: Area|MITRE use case|regex on loaded rules
    while IFS=';' read -r _a _uc _re; do
        _hit=$(grep -E "$_re" "$W/audit.rules" 2>/dev/null | head -1)
        _keys=$(grep -E "$_re" "$W/audit.rules" 2>/dev/null | sed -n 's/.*\(-k\|-F key=\|key=\)[[:space:]]*\([^[:space:]]*\).*/\2/p' | awk '!s[$0]++' | tr '\n' '|' | sed 's/|$//')
        rec "$W/auditareas.tsv" "$_a" "$_uc" "$([ -n "$_hit" ] && echo yes || echo no)" "$_hit" "$_keys"
    done <<'EOF'
Identity files (passwd, shadow, group);Account manipulation (T1098, T1136);(/etc/passwd|/etc/shadow)
Privilege rules (sudoers);Sudo abuse (T1548.003);/etc/sudoers
Command execution (execve);Execution (T1059);execve
Time changes;Defense evasion (T1070.006);(adjtimex|settimeofday|clock_settime|/etc/localtime)
Network environment (hostname, hosts);Discovery / persistence;(sethostname|setdomainname|/etc/hosts|/etc/hostname|/etc/issue)
Login records (lastlog, faillock);Brute force (T1110);(/var/log/lastlog|/var/run/faillock|/var/log/faillog|/var/log/tallylog)
Sessions (utmp, wtmp, btmp);Valid accounts (T1078);(/var/run/utmp|/var/log/wtmp|/var/log/btmp)
Permission changes (chmod, chown, xattr);Defense evasion (T1222.002);(chmod|chown|setxattr)
Failed file access (EACCES, EPERM);Discovery / collection;(EACCES|EPERM)
Mounts;Exfiltration to media (T1052);-S[[:space:]]*(mount|.*,mount)
File deletion (unlink, rename);Indicator removal (T1070.004);(unlink|rename)
Kernel modules;Rootkit / persistence (T1547.006);(init_module|finit_module|delete_module|/sbin/insmod|/usr/bin/kmod|/sbin/modprobe)
MAC policy (AppArmor, SELinux);Defense evasion (T1562.001);(/etc/apparmor|/etc/selinux)
Scheduled tasks (cron);Persistence (T1053.003);(/etc/cron|/var/spool/cron)
SSH configuration;Persistence (T1098.004);(/etc/ssh/sshd_config|authorized_keys)
EOF

    # log files
    for _lf in /var/log/auth.log /var/log/secure /var/log/messages /var/log/syslog /var/log/kern.log /var/log/audit/audit.log /var/log/cron /var/log/daemon.log /var/log/ufw.log /var/log/firewalld /var/log/sudo.log /var/log/fail2ban.log /var/log/dpkg.log /var/log/dnf.log /var/log/wtmp /var/log/btmp /var/log/lastlog; do
        [ -e "$_lf" ] || continue
        _sz=$(stat -c %s "$_lf" 2>/dev/null); _mt=$(stat -c %Y "$_lf" 2>/dev/null); _m=$(fmode "$_lf")
        rec "$W/logfiles.tsv" "$_lf" "$(( ${_sz:-0} / 1024 ))" "$(date -d "@$_mt" '+%Y-%m-%d %H:%M' 2>/dev/null)" "$(( (NOW_EPOCH - ${_mt:-0}) / 3600 ))" "$_m" "$(fowner "$_lf"):$(fgroup "$_lf")"
    done
    [ -d /var/log/journal ] && rec "$W/logfiles.tsv" "/var/log/journal (systemd journal)" "$(du -sk /var/log/journal 2>/dev/null | cut -f1)" "" "" "$(fmode /var/log/journal)" "$(fowner /var/log/journal):$(fgroup /var/log/journal)"
    # world-readable log files (CIS: no "other" access)
    LOG_WORLD=""; have find && LOG_WORLD=$(find /var/log -xdev -type f -perm -0004 ! -name wtmp ! -name lastlog ! -name 'lastlog*' ! -name '*.journal' 2>/dev/null | head -50 | tr '\n' '|' | sed 's/|$//')

    collect_coverage
}

collect_coverage() {
    # Events of the last N days: journal when available (root), else classic log files.
    : > "$W/events.txt"; COV_SRC=""
    if have journalctl && [ "$INIT" = systemd ] && [ "$IS_ROOT" = 1 ]; then
        # -n keeps the newest events when the window holds more than EVENT_MAX
        T 120 journalctl --since "-${EVENT_DAYS}d" -n "$EVENT_MAX" --no-pager -q -o short-iso 2>/dev/null > "$W/events.txt"
        [ -s "$W/events.txt" ] && COV_SRC="systemd journal (last $EVENT_DAYS days)"
    fi
    if [ ! -s "$W/events.txt" ]; then
        for _lf in /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/messages /var/log/syslog /var/log/cron /var/log/sudo.log; do [ -r "$_lf" ] && cat "$_lf"; done 2>/dev/null | tail -n "$EVENT_MAX" > "$W/events.txt"
        [ -s "$W/events.txt" ] && COV_SRC="log files (auth.log / secure / messages - whole file, not limited to $EVENT_DAYS days)"
    fi
    [ -s "$W/events.txt" ] || err "Logging & detection" "No readable system log (journal or /var/log): event coverage not measured$([ "$IS_ROOT" = 1 ] || echo " (run as root)")."
    EVENTS_READ=$(wc -l < "$W/events.txt" | tr -d ' ')
    _fwdyes=$(awk -F '\t' '$2=="yes"' "$W/fwd.tsv" | head -1 | cut -f1)
    [ -n "$_fwdyes" ] || _fwdyes=$(awk -F '\t' '$2 ~ /SIEM/ && $3=="Running" { print $1; exit }' "$W/agents.tsv")
    _fw="No"; [ -n "$_fwdyes" ] && _fw="Yes ($_fwdyes)"
    # Area|Event|regex|MITRE|key-event(yes/no)
    while IFS=';' read -r _area _ev _re _uc _key; do
        _n=0; [ -s "$W/events.txt" ] && _n=$(grep -cE "$_re" "$W/events.txt")
        _last=$(grep -E "$_re" "$W/events.txt" 2>/dev/null | tail -1 | awk '{ print ($1 ~ /^[0-9]{4}-/) ? substr($1,1,16) : $1 " " $2 " " $3 }')
        if [ ! -s "$W/events.txt" ]; then _stt="Not collected"; elif [ "$_n" -gt 0 ]; then _stt="Collected"; else _stt="Enabled - none in window"; fi
        rec "$W/coverage.tsv" "$_stt" "$_area" "$_ev" "$_uc" "$_n" "$_last" "${COV_SRC:-none}" "$_fw" "$_key"
    done <<'EOF'
Authentication;SSH logon (success);sshd(-session|-auth)?(\[[0-9]+\])?: Accepted ;Remote services, SSH (T1021.004);yes
Authentication;SSH logon (failure);sshd(-session|-auth)?(\[[0-9]+\])?: (Failed password|Invalid user|Connection closed by authenticating user|authentication failure);Brute force (T1110);yes
Authentication;Console / local logon;(login(\[[0-9]+\])?: |systemd-logind(\[[0-9]+\])?: New session);Valid accounts (T1078);no
Privilege;sudo command;sudo(\[[0-9]+\])?: .*COMMAND=;Sudo (T1548.003);yes
Privilege;sudo failure;sudo(\[[0-9]+\])?: .*(incorrect password|authentication failure|NOT in sudoers);Sudo abuse (T1548.003);yes
Privilege;su session;su(\[[0-9]+\])?: .*(session opened|Successful su|pam_unix\(su);Privilege escalation (T1548);no
Accounts;Account created;(useradd|adduser)(\[[0-9]+\])?: new user;Create account (T1136.001);yes
Accounts;Account / group changed or deleted;(usermod|userdel|groupadd|groupmod|groupdel|gpasswd|chpasswd)(\[[0-9]+\])?:;Account manipulation (T1098);yes
Accounts;Password changed;(passwd|chpasswd)(\[[0-9]+\])?: .*password (changed|updated);Account manipulation (T1098);no
Persistence;Cron job executed;(CRON|crond|cron)(\[[0-9]+\])?: ;Scheduled task (T1053.003);no
Persistence;Service started / stopped;systemd(\[1\])?: (Started|Stopped) ;Create or modify system process (T1543.002);no
Network;Firewall drop / reject;(UFW BLOCK|IN=.* OUT=.* SRC=|filter_IN_.*REJECT);Network scanning (T1046);no
Kernel;Kernel module loaded / tainted;kernel: .*(loading out-of-tree module|module verification failed|taints kernel);Rootkit (T1014);no
Defense;Audit daemon events;(auditd|audispd)(\[[0-9]+\])?:;Impair defenses (T1562.012);no
EOF
    # auditd events by key (audit.log, whole file)
    if [ -r /var/log/audit/audit.log ]; then
        grep -oE 'key="[^"]+"' /var/log/audit/audit.log 2>/dev/null | sort | uniq -c | sort -rn | head -40 | awk '{ k=$2; gsub(/key=|"/,"",k); print k "\t" $1 }' > "$W/auditkeys.tsv"
    fi
}

# ---------------------------------------------------------------- hardening / MAC / boot
collect_hardening() {
    MAC="none"; MAC_STATE="not enabled"
    if [ -r /sys/fs/selinux/enforce ]; then
        MAC=SELinux; [ "$(cat /sys/fs/selinux/enforce)" = 1 ] && MAC_STATE=enforcing || MAC_STATE=permissive
    elif have getenforce && [ "$(getenforce 2>/dev/null)" != Disabled ] && [ -n "$(getenforce 2>/dev/null)" ]; then
        MAC=SELinux; MAC_STATE=$(getenforce | tr 'A-Z' 'a-z')
    fi
    if [ "$MAC" = none ] && [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
        MAC=AppArmor; MAC_STATE=enabled
        if [ -r /sys/kernel/security/apparmor/profiles ]; then
            _e=$(grep -c '(enforce)' /sys/kernel/security/apparmor/profiles); _c=$(grep -c '(complain)' /sys/kernel/security/apparmor/profiles)
            MAC_STATE="enabled, $_e profile(s) enforcing, $_c complain"; MAC_ENFORCE=$_e
        fi
    fi
    SECBOOT=unknown
    if have mokutil; then SECBOOT=$(T 10 mokutil --sb-state 2>/dev/null | head -1)
    elif [ -d /sys/firmware/efi ]; then
        _v=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1)
        [ -n "$_v" ] && SECBOOT=$(od -An -t u1 "$_v" 2>/dev/null | awk '{ print ($NF==1) ? "SecureBoot enabled" : "SecureBoot disabled" }')
    else SECBOOT="Legacy BIOS boot (no UEFI)"; fi
    [ -n "$SECBOOT" ] || SECBOOT=unknown
    CMDLINE=$(cat /proc/cmdline 2>/dev/null)
}
