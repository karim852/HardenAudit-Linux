# shellcheck shell=sh
# HardenAudit for Linux - processes, directory services, password policy, applications / containers,
# software end of life. Read-only, like the other collectors.

# ====================================================================================== processes
# Secrets in command lines are replaced by *** before anything is written to the report:
#   --password x, PASSWORD=x, "password":"x", token=x&..., user:x@host in URLs, Authorization headers,
#   well-known token formats, and the options of common clients (mysql -px, sshpass -p x, curl -u user:x,
#   redis-cli -a x, ldapsearch -w x, smbclient -U user%x...). Arguments arrive separated by \001, so a
#   value with spaces is masked as a whole; "sh -c" strings are read as command lines of their own.
redact_procs() {
    awk -F '\t' -v OFS='\t' '
    function base(t) { gsub(/["\047()]/, "", t); sub(/.*\//, "", t); return tolower(t) }
    # value of every secret-looking key=value / key:value inside one string
    function kv(s,   o, l, p, q) {
        o = ""
        while (1) {
            l = tolower(s)
            if (!match(l, /((password|passwd|passphrase|pwd|token|secret|api[-_]?key|access[-_]?key|bindpw|credential)[a-z0-9_.-]*|(^|[^a-z])pass)["\047]?[ ]?[=:][ ]?["\047]?/)) return o s
            p = RSTART + RLENGTH - 1; o = o substr(s, 1, p); q = substr(s, p, 1); s = substr(s, p + 1)
            # a quoted value ends at its closing quote, another one at the next separator
            if (q == "\"" || q == "\047") { p = index(s, q); if (!p) return o (s != "" ? "***" : ""); if (p > 1) o = o "***"; s = substr(s, p) }
            else if (match(s, /[&,;"\047 }]/)) { q = RSTART; if (q > 1) o = o "***"; s = substr(s, q) } else { if (s != "") o = o "***"; return o }
        } }
    function url(s,   o, p, u, k) {   # scheme://user:secret@host (the secret can hold ":" or "@")
        o = ""
        while (match(s, /:\/\/[^\/ "\047]*@/)) {
            u = substr(s, RSTART + 3, RLENGTH - 4); o = o substr(s, 1, RSTART + 2); s = substr(s, RSTART + RLENGTH)
            k = index(u, ":"); if (k) u = substr(u, 1, k) "***"; else if (length(u) >= 20) u = "***"
            o = o u "@" }
        return o s }
    function up(v, sep,   k) { k = index(v, sep); return k ? substr(v, 1, k) "***" : v }   # user<sep>secret
    # one command line in t[1..n]; sub = 1 for the words of a "sh -c" string
    function red(t, n, sub_,   i, x, lt, b, skip, prog, login, auth, m, w, o, k, q) {
        skip = ""; prog = ""; login = 0; auth = 0
        for (i = 1; i <= n; i++) {
            x = t[i]; lt = tolower(x); b = base(x)
            if (x !~ /[:=@]/ && b ~ /^(mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mariadb|mariadb-dump|mariadb-admin|sshpass|curl|redis-cli|valkey-cli|ldap(search|add|modify|delete|passwd|whoami|compare|modrdn|exop)|smbclient|rpcclient|smbget|smbcacls|smbpasswd|mount|mount\.cifs|net|mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|docker|podman|helm|nerdctl|oras|skopeo|mosquitto_(pub|sub)|sqlcmd|bcp|tsql|isql|sqlplus|plink|pscp|psftp|ipmitool|zip|unzip|7z|7za|7zr|openssl|snmp(get|walk|set|bulkwalk|bulkget)|lftp|htpasswd|useradd|usermod|xfreerdp|wlfreerdp|xfreerdp3|rdesktop|svn|wget)$/) { if (skip == "") { prog = b; login = 0; continue } }
            if (b == "login") login = 1
            if (skip != "") {
                k = skip; skip = ""
                if (k == "all") t[i] = "***"; else if (k == "cookie") t[i] = (x ~ /=/) ? "***" : x; else t[i] = up(x, k)
                continue }
            if (auth) { if (lt ~ /^(bearer|basic|token|digest|negotiate)$/) continue; auth = 0; t[i] = "***"; continue }
            if (match(lt, /(proxy-)?authorization["\047]?[ ]?[:=]/)) { q = RSTART + RLENGTH - 1; if (q < length(x)) t[i] = substr(x, 1, q) " ***"; else auth = 1; continue }
            if (lt ~ /^["\047]?bearer$/) { skip = "all"; continue }
            if (match(lt, /(^|[^a-z])(set-)?cookie: ?/) && RSTART + RLENGTH <= length(x)) { t[i] = substr(x, 1, RSTART + RLENGTH - 1) "***"; continue }
            # an argument that holds a whole command line (sh -c "...")
            if (!sub_ && x ~ / / && x !~ /^-?-?[A-Za-z0-9_.-]+[=:]/) {
                m = split(url(kv(x)), w, " "); red(w, m, 1); o = ""; for (k = 1; k <= m; k++) o = o (k > 1 ? " " : "") w[k]; t[i] = o; continue }
            # options followed by the secret
            if (lt ~ /^-?-?(password|passwd|passphrase|pass|pwd|token|secret|api[-_]?key|apikey|auth[-_]?token|access[-_]?key|secret[-_]?key|client[-_]?secret|credentials?|bindpw|passin|passout|oauth2-bearer|proxy-password|http-password|ftp-password|requirepass|masterauth)$/) { skip = "all"; continue }
            if (prog ~ /^(mysql|mariadb)/) { if (x ~ /^-p./) { t[i] = "-p***"; continue } }
            else if (prog == "sshpass" || prog ~ /^mongo/ || prog == "rdesktop") { if (x == "-p") { skip = "all"; continue } if (x ~ /^-p./) { t[i] = "-p***"; continue } }
            else if (prog ~ /^(docker|podman|helm|nerdctl|oras|skopeo)$/) { if (login && x == "-p") { skip = "all"; continue } if (login && x ~ /^-p./) { t[i] = "-p***"; continue } }
            else if (prog == "curl") {
                if (x ~ /^-[a-zA-Z#]*[uU]$/ || lt ~ /^--(user|proxy-user)$/) { skip = ":"; continue }
                if (x ~ /^-[uU]./) { t[i] = up(x, ":"); continue }
                if (lt ~ /^--(user|proxy-user)=/) { t[i] = up(x, ":"); continue }
                if (x == "-b" || lt == "--cookie") { skip = "cookie"; continue } }
            else if (prog ~ /^(redis|valkey)-cli$/) { if (x == "-a") { skip = "all"; continue } if (x ~ /^-a./) { t[i] = "-a***"; continue } }
            else if (prog ~ /^ldap/) { if (x ~ /^-[a-zA-Z]*w$/ || (prog == "ldappasswd" && x ~ /^-[sa]$/)) { skip = "all"; continue } if (x ~ /^-w./) { t[i] = "-w***"; continue } }
            else if (prog ~ /^(smb|rpc|net$)/) { if (x == "-U" || lt == "--user") { skip = "%"; continue } if (x ~ /^-U./ || lt ~ /^--user=/) { t[i] = up(x, "%"); continue } }
            else if (prog ~ /^(mosquitto_|sqlcmd|bcp|tsql|isql|ipmitool|zip|unzip)/) { if (x == "-P") { skip = "all"; continue } if (x ~ /^-P./) { t[i] = "-P***"; continue } }
            else if (prog ~ /^7z/) { if (x ~ /^-p./) { t[i] = "-p***"; continue } }
            else if (prog ~ /^(plink|pscp|psftp)$/) { if (x == "-pw") { skip = "all"; continue } }
            else if (prog ~ /^snmp/) { if (x ~ /^-[cAX]$/) { skip = "all"; continue } if (x ~ /^-[cAX]./) { t[i] = substr(x, 1, 2) "***"; continue } }
            else if (prog == "lftp") { if (x == "-u") { skip = ","; continue } }
            else if (prog ~ /^(useradd|usermod)$/) { if (x == "-p") { skip = "all"; continue } }
            else if (prog ~ /freerdp/) { if (lt ~ /^\/p:/) { t[i] = "/p:***"; continue } }
            else if (prog == "sqlplus") { if (x ~ /^[^\/@-][^\/@]*\/./) { q = index(x, "/"); k = index(x, "@"); t[i] = substr(x, 1, q) "***" (k > q ? substr(x, k) : ""); continue } }
            else if (prog == "openssl") { if (x ~ /^-[kK]$/) { skip = "all"; continue } }
            if (prog == "htpasswd" && i == n && n > 3) { t[i] = "***"; continue }
            if (lt ~ /^pass:./) { t[i] = "pass:***"; continue }
            if (length(x) > 20 && x ~ /^(gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|sk-|hvs\.|AKIA|ASIA|eyJ[A-Za-z0-9_-]*\.)/) { t[i] = "***"; continue }
            # --password=anything up to the end of the argument, then key=value pairs and URLs inside it
            if (lt ~ /^-?-?[a-z0-9_.-]*(password|passwd|passphrase|pwd|token|secret|api[-_]?key|access[-_]?key|bindpw)[a-z0-9_.-]*[=:]/) { k = index(x, "="); q = index(x, ":"); if (!k || (q && q < k)) k = q; t[i] = substr(x, 1, k) "***"; continue }
            t[i] = url(kv(x)) } }
    { n = split($6, t, "\001"); while (n > 0 && t[n] == "") n--
      if (n == 1) { one = t[1]; n = split(one, t, " "); red(t, n, 1) } else red(t, n, 0)
      o = ""; for (i = 1; i <= n; i++) o = o (i > 1 ? " " : "") t[i]
      $6 = substr(o, 1, 400); print }' "$W/procs.tsv" > "$W/procs.tmp" && mv "$W/procs.tmp" "$W/procs.tsv"
}

# owner_batch IN OUT : IN = one path per line -> OUT = "path<TAB>package" (merged /usr aware)
owner_batch() {
    : > "$2"; [ -s "$1" ] || return 0
    awk '{ print; if ($0 ~ /^\/usr\/(s?bin|lib)\//) { a=$0; sub(/^\/usr/,"",a); print a } else if ($0 ~ /^\/(s?bin|lib)\//) print "/usr" $0 }' "$1" | awk '!s[$0]++' > "$1.q"
    case "$PKG" in
        dpkg) xargs dpkg -S < "$1.q" 2>/dev/null | awk '{ p=$1; sub(/:$/,"",p); sub(/:.*/,"",p); $1=""; sub(/^ /,""); n=split($0, f, ", "); for (i=1;i<=n;i++) print f[i] "\t" p }' > "$2.raw" ;;
        rpm) while read -r _f; do _o=$(rpm -qf "$_f" 2>/dev/null) && printf '%s\t%s\n' "$_f" "$(printf '%s' "$_o" | head -1)"; done < "$1.q" > "$2.raw" ;;
        apk) xargs apk info --who-owns < "$1.q" 2>/dev/null | awk '/ is owned by / { split($0, a, " is owned by "); print a[1] "\t" a[2] }' > "$2.raw" ;;
        pacman) while read -r _f; do _o=$(pacman -Qoq "$_f" 2>/dev/null) && printf '%s\t%s\n' "$_f" "$_o"; done < "$1.q" > "$2.raw" ;;
        *) : > "$2.raw" ;;
    esac
    awk -F '\t' 'NR==FNR { o[$1]=$2; next } { p=$0; a=p; if (p ~ /^\/usr\//) sub(/^\/usr/,"",a); else a="/usr" p; print p "\t" ((p in o) ? o[p] : ((a in o) ? o[a] : "")) }' "$2.raw" "$1" > "$2"
}

collect_processes_view() {
    : > "$W/proc_view.tsv"; : > "$W/proc_users.tsv"
    PROC_TOTAL=$(awk -F '\t' '$13!="yes"' "$W/procs.tsv" | wc -l | tr -d ' ')
    PROC_KTHREADS=$(awk -F '\t' '$13=="yes"' "$W/procs.tsv" | wc -l | tr -d ' ')
    awk -F '\t' '$13!="yes" && $3!="" { print $3 }' "$W/procs.tsv" | sort -u | head -600 > "$W/proc_exes.txt"
    owner_batch "$W/proc_exes.txt" "$W/proc_owner.tsv"
    # user names for uids not in /etc/passwd (directory users) through NSS, a few lookups only
    awk -F '\t' '$13!="yes" { print $4 }' "$W/procs.tsv" | sort -u | while read -r _u; do
        _n=$(awk -F: -v u="$_u" '$3==u { print $1; exit }' /etc/passwd)
        [ -n "$_n" ] || { have getent && _n=$(T 5 getent passwd "$_u" 2>/dev/null | cut -d: -f1); }
        rec "$W/proc_users.tsv" "$_u" "${_n:-$_u}"
    done
    # 1 pid 2 user 3 uid 4 name 5 exe 6 package 7 deleted 8 ppid 9 rssKB 10 start 11 unit 12 container 13 state 14 cmd 15 flags
    awk -F '\t' -v OFS='\t' -v sf="$AWK_STRFTIME" -v me="$$" '
        FILENAME==ARGV[1] { own[$1]=$2; next }
        FILENAME==ARGV[2] { un[$1]=$2; next }
        FILENAME==ARGV[3] && !both { if (FNR==1 && pass++) both=1; else { pp[$1]=$7; cm[$1]=$6; next } }
        both==1 { both=2; for (p=me; p in pp && p>1 && n++<50; p=pp[p]) if (p==me || cm[p] ~ /hardenaudit-linux\.sh/) mine[p]=1 }
        function audit(p,   i) { for (i=0; i<50; i++) { if (p in mine) return 1; if (!(p in pp)) return 0; p=pp[p] } return 0 }
        $13=="yes" { next }
        {
            exe=$3; c=$6; fl=""
            # this audit (this script, the sudo / shell that started it, its helpers) is not judged. The name
            # alone is not enough: a program could hide behind it.
            if (audit($1)) { print $1, ($4 in un ? un[$4] : $4), $4, $2, exe, ((exe in own) ? own[exe] : ""), $10, $7, $8, (($9>0 && sf=="yes") ? strftime("%Y-%m-%d %H:%M", $9) : ""), $5, $12, $11, c, "this audit"; next }
            if ($10=="yes" && exe !~ /memfd:/) fl=fl "deleted executable;"
            if (exe ~ /^\/(tmp|var\/tmp|dev\/shm|run\/user|home)\// || exe ~ /^\/root\//) fl=fl "runs from a user-writable folder;"
            if (exe ~ /^memfd:|^\/memfd:/) fl=fl "runs from memory (memfd);"
            if ($2 ~ /^(sh|bash|dash|ash|zsh|python[0-9.]*|perl|php[0-9.]*|node|ruby)$/ && c ~ / \/(tmp|var\/tmp|dev\/shm)\//) fl=fl "script in a temporary folder;"
            lc=tolower(c)
            # the shell and nc must be whole words: "ssh -i key" and "rsync -e ssh" are not reverse shells
            if (lc ~ /\/dev\/(tcp|udp)\/|(^|[^a-z0-9_.-])(ba|da|z|k|a)?sh -i( |$)|(^|[^a-z0-9_.-])(nc|ncat|netcat)(\.[a-z]+)?( .*)? -[a-z]*e |(^|[^a-z0-9_.-])socat .*exec|python[0-9.]* -c .*socket|perl -e .*socket|php -r .*fsockopen/) fl=fl "reverse-shell pattern;"
            if (lc ~ /xmrig|minerd|cpuminer|stratum\+tcp|cryptonight|kdevtmpfsi|kinsing|ethminer|nbminer|lolminer/) fl=fl "crypto-miner pattern;"
            if (c ~ /^\[/ && exe != "") fl=fl "named like a kernel thread;"
            o=(exe in own) ? own[exe] : ""
            st=($9>0 && sf=="yes") ? strftime("%Y-%m-%d %H:%M", $9) : ""
            print $1, ($4 in un ? un[$4] : $4), $4, $2, exe, o, $10, $7, $8, st, $5, $12, $11, c, fl
        }' "$W/proc_owner.tsv" "$W/proc_users.tsv" "$W/procs.tsv" "$W/procs.tsv" | sort -t "$TAB" -k1,1n > "$W/proc_view.tsv"
    awk -F '\t' '{ n[$2]++; m[$2]+=$9 } END { for (u in n) printf "%s\t%d\t%d\n", u, n[u], m[u]/1024 }' "$W/proc_view.tsv" | sort -t "$TAB" -k2,2nr > "$W/proc_byuser.tsv"
    [ "$IS_ROOT" = 1 ] || err "Processes" "Executable paths of other users' processes are hidden without root."
}

# ====================================================================================== directory services
dirkv() { rec "$W/dir_kv.tsv" "$1" "$2"; }
collect_directory() {
    : > "$W/dir_kv.tsv"; : > "$W/dir_sssd.tsv"; : > "$W/dir_realm.tsv"; : > "$W/dir_sudo.tsv"; : > "$W/dir_users.tsv"; : > "$W/dir_keytab.tsv"; : > "$W/dir_issues.tsv"
    DIR_TYPE=""; DIR_DOMAIN=""; DIR_JOINED=no; DIR_SERVERS=""; DIR_ACCESS=""; DIR_CLIENT=""
    # realmd
    if have realm; then
        T 15 realm list 2>/dev/null > "$W/realm.raw"
        if [ -s "$W/realm.raw" ]; then
            awk '/^[^ ]/ { r=$1; next } /^ +[a-z-]+: / { k=$1; sub(/:$/,"",k); v=$0; sub(/^ +[a-z-]+: /,"",v); print r "\t" k "\t" v }' "$W/realm.raw" > "$W/dir_realm.tsv"
            DIR_DOMAIN=$(awk -F '\t' '$2=="domain-name" { print $3; exit }' "$W/dir_realm.tsv")
            [ "$(awk -F '\t' '$2=="configured" { print $3; exit }' "$W/dir_realm.tsv")" = kerberos-member ] && DIR_JOINED=yes
            DIR_TYPE=$(awk -F '\t' '$2=="server-software" { print $3; exit }' "$W/dir_realm.tsv"); DIR_CLIENT=$(awk -F '\t' '$2=="client-software" { print $3; exit }' "$W/dir_realm.tsv")
            DIR_ACCESS=$(awk -F '\t' '$2=="login-policy" { print $3; exit }' "$W/dir_realm.tsv")
            _pl=$(awk -F '\t' '$2=="permitted-logins" || $2=="permitted-groups" { print $2 ": " $3 }' "$W/dir_realm.tsv" | tr '\n' ';')
            [ -n "$_pl" ] && DIR_ACCESS="$DIR_ACCESS ($_pl)"
        fi
    fi
    # SSSD
    if [ -e /etc/sssd/sssd.conf ]; then
        _st=$(fstat /etc/sssd/sssd.conf); dirkv "sssd.conf permissions" "$_st"
        case "$_st" in "600 root "*|"400 root "*) ;; *) rec "$W/dir_issues.tsv" "keyperm" "/etc/sssd/sssd.conf is $_st (sssd expects 0600 root)";; esac
        if [ -r /etc/sssd/sssd.conf ]; then
            cat /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null | awk '
                /^[ \t]*[#;]/ || /^[ \t]*$/ { next }
                /^[ \t]*\[/ { s=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",s); next }
                { k=$0; v=$0; sub(/[ \t]*=.*/,"",k); gsub(/^[ \t]+/,"",k); sub(/^[^=]*=[ \t]*/,"",v); gsub(/[ \t]+$/,"",v)
                  if (tolower(k) ~ /(password|authtok|secret)/ && v != "") v="(set, value not copied)"
                  print s "\t" k "\t" v }' > "$W/dir_sssd.tsv"
            _dom=$(awk -F '\t' '$1 ~ /^domain\// { d=$1; sub(/^domain\//,"",d); print d; exit }' "$W/dir_sssd.tsv")
            _idp=$(awk -F '\t' '$1 ~ /^domain\// && $2=="id_provider" { print $3; exit }' "$W/dir_sssd.tsv")
            [ -n "$DIR_DOMAIN" ] || DIR_DOMAIN=$_dom
            [ -n "$DIR_TYPE" ] || case "$_idp" in ad) DIR_TYPE="active-directory" ;; ipa) DIR_TYPE="ipa" ;; ldap) DIR_TYPE="ldap" ;; esac
            DIR_CLIENT=${DIR_CLIENT:-sssd}
            DIR_SERVERS=$(awk -F '\t' '$2 ~ /^(ad_server|ipa_server|ldap_uri|krb5_server|ad_backup_server)$/ { print $3 }' "$W/dir_sssd.tsv" | tr '\n' ' ')
            [ -n "$_idp" ] && [ "$_idp" != files ] && [ "$_idp" != proxy ] && DIR_JOINED=yes
            _acc=$(awk -F '\t' '$1 ~ /^domain\// && $2=="access_provider" { print $3; exit }' "$W/dir_sssd.tsv")
            [ -n "$_acc" ] || case "$_idp" in ad) _acc="ad (default: GPO-based)" ;; ipa) _acc="ipa (default: HBAC rules)" ;; *) _acc="permit (default: every directory user)" ;; esac
            _ag=$(awk -F '\t' '$2 ~ /^(simple_allow_groups|simple_allow_users|ldap_access_filter|ad_access_filter)$/ { print $2 "=" $3 }' "$W/dir_sssd.tsv" | tr '\n' ' ')
            [ -n "$DIR_ACCESS" ] || DIR_ACCESS="access_provider $_acc${_ag:+; $_ag}"
            # issues
            awk -F '\t' '$2=="ldap_uri" || $2=="ldap_backup_uri" { print $3 }' "$W/dir_sssd.tsv" | tr ', ' '\n\n' | grep -E '^ldap://' > "$W/ldapclear.txt"
            _stls=$(awk -F '\t' '$2=="ldap_id_use_start_tls" { print tolower($3); exit }' "$W/dir_sssd.tsv")
            [ -s "$W/ldapclear.txt" ] && [ "$_stls" != true ] && rec "$W/dir_issues.tsv" "cleartext" "sssd: $(tr '\n' ' ' < "$W/ldapclear.txt")without ldap_id_use_start_tls"
            _rq=$(awk -F '\t' '$2=="ldap_tls_reqcert" { print tolower($3); exit }' "$W/dir_sssd.tsv")
            case "$_rq" in never|allow) rec "$W/dir_issues.tsv" "nocertcheck" "sssd: ldap_tls_reqcert = $_rq" ;; esac
            case "$_acc" in permit*) rec "$W/dir_issues.tsv" "allusers" "sssd access_provider = $_acc: every directory account can log on" ;; esac
            _cc=$(awk -F '\t' '$2=="cache_credentials" { print tolower($3); exit }' "$W/dir_sssd.tsv")
            _oe=$(awk -F '\t' '$1=="pam" && $2=="offline_credentials_expiration" { print $3; exit }' "$W/dir_sssd.tsv")
            [ "$_cc" = true ] && { [ -z "$_oe" ] || [ "$_oe" = 0 ]; } && rec "$W/dir_issues.tsv" "cache" "cache_credentials = true and offline_credentials_expiration = ${_oe:-0 (unlimited)}"
            _gpo=$(awk -F '\t' '$2=="ad_gpo_access_control" { print $3; exit }' "$W/dir_sssd.tsv")
            [ "$_idp" = ad ] && [ "$_gpo" = disabled ] && rec "$W/dir_issues.tsv" "allusers" "ad_gpo_access_control = disabled: AD logon rights (GPO) are not enforced"
        else err "Directory services" "/etc/sssd/sssd.conf not readable (run as root): SSSD settings not collected."; fi
        if svc_active sssd; then dirkv "SSSD service" "running"; else dirkv "SSSD service" "not running"; [ "$DIR_JOINED" = yes ] && rec "$W/dir_issues.tsv" "down" "sssd is configured but not running"; fi
    fi
    # Winbind / Samba AD member
    if [ -r /etc/samba/smb.conf ] && grep -qiE '^[[:space:]]*security[[:space:]]*=[[:space:]]*ads' /etc/samba/smb.conf; then
        DIR_JOINED=yes; DIR_TYPE=${DIR_TYPE:-active-directory}; DIR_CLIENT=${DIR_CLIENT:-winbind}
        [ -n "$DIR_DOMAIN" ] || DIR_DOMAIN=$(cfg_val realm /etc/samba/smb.conf | tr 'A-Z' 'a-z')
        dirkv "Samba security" "ads (workgroup $(cfg_val workgroup /etc/samba/smb.conf))"
        if have wbinfo; then _t=$(T 10 wbinfo -t 2>&1 | tail -1); dirkv "Winbind trust check (wbinfo -t)" "${_t:-no answer}"; fi
    fi
    # nslcd / nss-pam-ldapd and OpenLDAP client
    for _f in /etc/nslcd.conf /etc/nss-ldapd.conf; do
        [ -e "$_f" ] || continue
        DIR_CLIENT=${DIR_CLIENT:-nslcd}; DIR_TYPE=${DIR_TYPE:-ldap}
        dirkv "$_f permissions" "$(fstat "$_f")"
        [ -r "$_f" ] || continue
        _u=$(cfg_cat "$_f" | awk '$1=="uri" { $1=""; print }' | tr '\n' ' '); [ -n "$_u" ] && { DIR_SERVERS="${DIR_SERVERS}$_u"; DIR_JOINED=yes; }
        _ssl=$(cfg_val ssl "$_f"); _rq=$(cfg_val tls_reqcert "$_f")
        dirkv "nslcd uri / base" "$_u / $(cfg_val base "$_f")"; dirkv "nslcd ssl / tls_reqcert" "${_ssl:-off} / ${_rq:-demand (default)}"
        printf '%s' "$_u" | grep -q 'ldap://' && [ "$_ssl" != start_tls ] && rec "$W/dir_issues.tsv" "cleartext" "nslcd: $_u with ssl ${_ssl:-off}"
        case "$_rq" in never|allow) rec "$W/dir_issues.tsv" "nocertcheck" "nslcd: tls_reqcert = $_rq" ;; esac
        cfg_cat "$_f" | grep -qE '^bindpw[[:space:]]+[^[:space:]]' && { rec "$W/dir_issues.tsv" "bindpw" "$_f contains bindpw (bind password in clear text)"; rec "$W/secrets.tsv" "$_f" "bindpw"; }
    done
    for _f in /etc/ldap/ldap.conf /etc/openldap/ldap.conf; do
        [ -r "$_f" ] || continue
        _u=$(cfg_val URI "$_f"); _rq=$(cfg_val TLS_REQCERT "$_f")
        [ -n "$_u$_rq" ] && dirkv "$_f" "URI ${_u:-not set}; BASE $(cfg_val BASE "$_f"); TLS_REQCERT ${_rq:-demand (default)}"
        case "$_rq" in never|allow) rec "$W/dir_issues.tsv" "nocertcheck" "$_f: TLS_REQCERT $_rq" ;; esac
    done
    # FreeIPA
    if [ -r /etc/ipa/default.conf ]; then
        DIR_TYPE=ipa; DIR_JOINED=yes; DIR_CLIENT=${DIR_CLIENT:-ipa-client}
        [ -n "$DIR_DOMAIN" ] || DIR_DOMAIN=$(cfg_val domain /etc/ipa/default.conf)
        dirkv "FreeIPA server" "$(cfg_val server /etc/ipa/default.conf)"
    fi
    # NSS sources
    [ -r /etc/nsswitch.conf ] && for _db in passwd group shadow sudoers; do _v=$(awk -v d="$_db:" '$1==d { $1=""; sub(/^ /,""); print; exit }' /etc/nsswitch.conf); [ -n "$_v" ] && dirkv "nsswitch $_db" "$_v"; done
    # Kerberos
    if [ -r /etc/krb5.conf ]; then _dr=$(cfg_val default_realm /etc/krb5.conf); [ -n "$_dr" ] && dirkv "Kerberos default realm (krb5.conf)" "$_dr"; fi
    if [ -e /etc/krb5.keytab ]; then
        _st=$(fstat /etc/krb5.keytab); dirkv "Kerberos keytab /etc/krb5.keytab" "$_st"
        case "$_st" in "600 root "*|"400 root "*) ;; *) rec "$W/dir_issues.tsv" "keyperm" "/etc/krb5.keytab is $_st (the machine account key must be readable by root only)" ;; esac
        if have klist && [ "$IS_ROOT" = 1 ]; then T 10 klist -k -t /etc/krb5.keytab 2>/dev/null | awk 'NR>3 && NF>=4 { print $NF "\t" $1 "\t" $2 " " $3 }' | awk -F '\t' '!s[$1]++' | head -20 > "$W/dir_keytab.tsv"; fi
        [ -n "$DIR_DOMAIN" ] || DIR_DOMAIN=$(cfg_val default_realm /etc/krb5.conf 2>/dev/null | tr 'A-Z' 'a-z')
        [ -n "$DIR_TYPE" ] || DIR_TYPE="kerberos"
    fi
    # Domain principals in sudoers (%group@domain, DOMAIN\group, %"domain admins"...)
    awk -F '\t' '{ p=$2 } p ~ /@|\\\\|^%"|^%[^ ]*\\ / || tolower(p) ~ /domain|admins|^%[a-z0-9_.-]+\\\\/ { print $2 "\t" $3 "\t" $4 "\t" $5 "\t" $1 }' "$W/sudoers.tsv" 2>/dev/null > "$W/dir_sudo.tsv"
    _sp=$(awk -F '\t' '$1 ~ /^domain\// && $2=="sudo_provider" { print $3; exit }' "$W/dir_sssd.tsv" 2>/dev/null)
    grep -qE '^sudoers:.*(sss|ldap)' /etc/nsswitch.conf 2>/dev/null && dirkv "sudo rules from the directory" "yes (nsswitch sudoers${_sp:+, sssd sudo_provider $_sp}): rules stored in AD / LDAP are not visible from this host"
    # Directory accounts seen on this host: home folders and wtmp logons of names absent from /etc/passwd
    if [ "$DIR_JOINED" = yes ] || [ -n "$DIR_TYPE" ]; then
        { _islocal() { awk -F: -v n="$1" '$1==n { f=1 } END { exit !f }' /etc/passwd; }
          for _h in /home/*; do
            [ -d "$_h" ] || continue; _n=${_h##*/}
            case "$_n" in lost+found) continue ;; esac
            _islocal "$_n" && continue
            _sub=$(ls -d "$_h"/*/ 2>/dev/null | head -50)
            # /home/DOMAIN/user (winbind template) when the folder only holds user folders, else /home/user[@domain]
            if [ -n "$_sub" ] && [ ! -e "$_h/.bashrc" ] && [ ! -e "$_h/.profile" ]; then
                for _s in $_sub; do _s=${_s%/}; printf '%s\\%s\thome folder\t%s\t%s\n' "$_n" "${_s##*/}" "$_s" "$(date -d "@$(stat -c %Y "$_s" 2>/dev/null)" '+%Y-%m-%d' 2>/dev/null)"; done
            else
                printf '%s\thome folder\t%s\t%s\n' "$_n" "$_h" "$(date -d "@$(stat -c %Y "$_h" 2>/dev/null)" '+%Y-%m-%d' 2>/dev/null)"
            fi
          done
          if have last && [ -r /var/log/wtmp ]; then
            T 20 last -w -F 2>/dev/null | awk 'NF>=8 && $1!="reboot" && $1!="wtmp" && !s[$1]++ { print $1 "\t" $3 " " $4 " " $5 " " $6 " " $7 }' | while IFS="$TAB" read -r _u _d; do
                _islocal "$_u" && continue
                printf '%s\tlogon (wtmp)\t\t%s\n' "$_u" "$_d"
            done
          fi
        } | awk -F '\t' '!s[$1 $2]++' | head -200 > "$W/dir_users.tsv"
    fi
    # keep the platform role text consistent with what was found here
    if [ "$DIR_JOINED" = yes ] && [ -z "$REALM" ]; then REALM=$DIR_DOMAIN; REALM_TYPE=${DIR_CLIENT:-directory}; ROLE_TEXT="$ROLE, joined to $REALM ($REALM_TYPE)"; DOMAIN_TXT=$REALM; fi
}

# ====================================================================================== password policy
polrow() { rec "$W/pwpol.tsv" "$1" "$2" "$3" "$4" "$5"; }   # source setting value recommended status
collect_pwpolicy() {
    : > "$W/pwpol.tsv"; : > "$W/pwacct.tsv"; : > "$W/pwweak.tsv"
    _ld=/etc/login.defs
    _cmp() {  # value op limit -> OK / Weak / Not set
        [ -z "$1" ] && { echo "Not set"; return; }
        case "$1" in *[!0-9-]*) echo "Check"; return ;; esac
        if [ "$1" "$2" "$3" ] 2>/dev/null; then echo OK; else echo Weak; fi
    }
    for _x in "PASS_MAX_DAYS;-le;365;365 or less" "PASS_MIN_DAYS;-ge;1;1 or more" "PASS_WARN_AGE;-ge;7;7 or more"; do
        IFS=';' read -r _k _op _lim _rec <<EOF
$_x
EOF
        _v=$(cfg_val "$_k" "$_ld"); _s=$(_cmp "$_v" "$_op" "$_lim"); [ "$_v" = 99999 ] && _s=Weak
        polrow "login.defs (new accounts)" "$_k" "${_v:-not set}" "$_rec" "$_s"
    done
    _em=$(cfg_val ENCRYPT_METHOD "$_ld")
    polrow "login.defs (new accounts)" ENCRYPT_METHOD "${_em:-not set}" "SHA512 or YESCRYPT" "$(printf '%s' "$_em" | grep -qiE '^(sha512|yescrypt)$' && echo OK || { [ -z "$_em" ] && echo 'Not set' || echo Weak; })"
    for _k in SHA_CRYPT_MIN_ROUNDS YESCRYPT_COST_FACTOR LOGIN_RETRIES FAIL_DELAY UMASK; do _v=$(cfg_val "$_k" "$_ld"); [ -n "$_v" ] && polrow "login.defs (new accounts)" "$_k" "$_v" "" "Info"; done
    _in=$(sed -n 's/^INACTIVE=//p' /etc/default/useradd 2>/dev/null)
    polrow "useradd defaults" "INACTIVE (days after expiry before lock)" "${_in:--1 (never)}" "45 or less" "$( [ -n "$_in" ] && [ "$_in" -ge 0 ] && [ "$_in" -le 45 ] 2>/dev/null && echo OK || echo Weak)"
    # PAM stack (Debian common-*, RHEL system-auth / password-auth, SUSE common-*, Alpine base-*)
    _pf=""; for _f in /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/base-password /etc/pam.d/base-auth /etc/pam.d/passwd /etc/pam.d/login /etc/pam.d/sshd; do [ -r "$_f" ] && _pf="$_pf $_f"; done
    cfg_cat $_pf | grep -E 'pam_(pwquality|cracklib|passwdqc|faillock|tally2|pwhistory|unix)\.so' | awk '!s[$0]++' > "$W/pam_lines.txt"
    _pam=$(cat "$W/pam_lines.txt")
    _mod=$(printf '%s\n' "$_pam" | grep -oE 'pam_(pwquality|cracklib|passwdqc)' | head -1)
    _pq() { _a=$(printf '%s\n' "$_pam" | grep -E 'pam_(pwquality|cracklib)\.so' | grep -oE "(^| )$1=[^ ]+" | head -1 | sed 's/.*=//'); [ -n "$_a" ] && { echo "$_a"; return; }; cfg_val "$1" /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; }
    if [ -n "$_mod" ]; then
        _ml=$(_pq minlen); polrow "$_mod" "minlen" "${_ml:-8 (default)}" "14 or more" "$(_cmp "${_ml:-8}" -ge 14)"
        _mc=$(_pq minclass); _cr=0; for _c in dcredit ucredit lcredit ocredit; do _v=$(_pq "$_c"); case "$_v" in -[1-9]*) _cr=$((_cr+1)) ;; esac; done
        polrow "$_mod" "minclass / required classes" "minclass ${_mc:-0}, $_cr credit rule(s)" "3 or more classes" "$( { [ "${_mc:-0}" -ge 3 ] || [ "$_cr" -ge 3 ]; } 2>/dev/null && echo OK || echo Weak)"
        for _k in maxrepeat dictcheck usercheck enforce_for_root retry difok; do _v=$(_pq "$_k"); polrow "$_mod" "$_k" "${_v:-default}" "$(case $_k in maxrepeat) echo '3 or less' ;; dictcheck|usercheck) echo '1' ;; enforce_for_root) echo 'set' ;; *) echo '' ;; esac)" "$(case $_k in
            maxrepeat) [ -n "$_v" ] && [ "$_v" -ge 1 ] && [ "$_v" -le 3 ] 2>/dev/null && echo OK || echo Weak ;;
            dictcheck|usercheck) [ "${_v:-1}" = 0 ] && echo Weak || echo OK ;;
            enforce_for_root) printf '%s\n' "$_pam" | grep -q 'enforce_for_root' || grep -qE '^[[:space:]]*enforce_for_root' /etc/security/pwquality.conf 2>/dev/null && echo OK || echo Weak ;;
            *) echo Info ;; esac)"; done
    else
        polrow "PAM" "Password quality module" "none (pam_unix only: minimum length 6, no complexity)" "pam_pwquality" "Weak"
    fi
    _dn=$(printf '%s\n' "$_pam" | grep -E 'pam_(faillock|tally2)\.so' | grep -oE 'deny=[0-9]+' | head -1 | cut -d= -f2)
    _flm=$(printf '%s\n' "$_pam" | grep -oE 'pam_(faillock|tally2)' | head -1)
    if [ -n "$_flm" ]; then
        [ -n "$_dn" ] || _dn=$(cfg_val deny /etc/security/faillock.conf); _dn=${_dn:-3}
        polrow "$_flm" "deny (failed attempts before lock)" "$_dn" "1 to 5" "$( [ "$_dn" -ge 1 ] && [ "$_dn" -le 5 ] 2>/dev/null && echo OK || echo Weak)"
        _ut=$(printf '%s\n' "$_pam" | grep -oE 'unlock_time=[0-9]+' | head -1 | cut -d= -f2); [ -n "$_ut" ] || _ut=$(cfg_val unlock_time /etc/security/faillock.conf)
        polrow "$_flm" "unlock_time (seconds)" "${_ut:-600 (default)}" "900 or more (or 0 = manual unlock)" "$( _u=${_ut:-600}; { [ "$_u" = 0 ] || [ "$_u" -ge 900 ]; } 2>/dev/null && echo OK || echo Weak)"
        _fi=$(cfg_val fail_interval /etc/security/faillock.conf); polrow "$_flm" "fail_interval (seconds)" "${_fi:-900 (default)}" "" "Info"
        _edr=no; { printf '%s\n' "$_pam" | grep -q even_deny_root || grep -qE '^[[:space:]]*even_deny_root' /etc/security/faillock.conf 2>/dev/null; } && _edr=yes
        polrow "$_flm" "even_deny_root" "$_edr" "yes" "$([ $_edr = yes ] && echo OK || echo Info)"
    else
        polrow "PAM" "Account lockout module" "none (pam_faillock / pam_tally2 not in the PAM stack)" "pam_faillock deny=5" "Weak"
    fi
    _rm=$(printf '%s\n' "$_pam" | grep -E 'pam_(pwhistory|unix)\.so' | grep -oE 'remember=[0-9]+' | head -1 | cut -d= -f2); [ -n "$_rm" ] || _rm=$(cfg_val remember /etc/security/pwhistory.conf)
    polrow "pam_pwhistory / pam_unix" "remember (password history)" "${_rm:-not set (no history)}" "5 or more (24 for CIS Windows parity)" "$( [ -z "$_rm" ] && echo Weak || _cmp "$_rm" -ge 5)"
    _ph=$(printf '%s\n' "$_pam" | grep -E '^password.*pam_unix\.so' | grep -oE 'sha512|yescrypt|sha256|md5|bigcrypt|blowfish|gost_yescrypt' | head -1)
    polrow "pam_unix" "hash for new passwords" "${_ph:-${_em:-default}}" "sha512 or yescrypt" "$(printf '%s' "${_ph:-$_em}" | grep -qiE '^(sha512|yescrypt|blowfish|gost_yescrypt)$' && echo OK || echo Weak)"
    _nul=$(printf '%s\n' "$_pam" | grep -E '^auth.*pam_unix\.so.*nullok' | head -1)
    polrow "pam_unix" "nullok (accept empty passwords)" "$([ -n "$_nul" ] && echo 'yes' || echo 'no')" "no" "$([ -n "$_nul" ] && echo Weak || echo OK)"
    PW_WEAK=$(awk -F '\t' '$5=="Weak"' "$W/pwpol.tsv" | wc -l | tr -d ' ')
    PW_MOD=${_mod:-none}; PW_LOCK=${_flm:-none}; PW_NULLOK=$([ -n "$_nul" ] && echo yes || echo no)

    # per account: chage -l (as asked by auditors) with /etc/shadow as fallback; hash algorithm from the hash prefix
    PW_CHAGE=no; { have chage && [ "$IS_ROOT" = 1 ]; } && PW_CHAGE=yes
    awk -F '\t' '$6=="yes" || $7 ~ /^Set/ || $2==0 { print $1 }' "$W/accounts.tsv" | while read -r _u; do
        _lc=""; _pe=""; _pi=""; _ae=""; _mn=""; _mx=""; _wn=""; _src="shadow"
        if [ "$PW_CHAGE" = yes ]; then
            LC_ALL=C T 5 chage -l "$_u" > "$W/chage.out" 2>/dev/null && _src="chage -l"
            _g() { awk -F ': ' -v k="$1" 'index($1,k)==1 { sub(/^[ \t]+/,"",$2); print $2; exit }' "$W/chage.out"; }
            _lc=$(_g "Last password change"); _pe=$(_g "Password expires"); _pi=$(_g "Password inactive"); _ae=$(_g "Account expires")
            _mn=$(_g "Minimum number of days"); _mx=$(_g "Maximum number of days"); _wn=$(_g "Number of days of warning")
        fi
        _sh=""; [ "$SHADOW_OK" = 1 ] && _sh=$(awk -F: -v u="$_u" '$1==u { print; exit }' /etc/shadow)
        _hash=$(printf '%s' "$_sh" | cut -d: -f2); _alg="none"
        _h=${_hash#!}; _h=${_h#!}
        case "$_hash" in
            '') [ -n "$_sh" ] && _alg="empty (no password)" || _alg="unknown"; _h="-" ;;
            '!'|'!!'|'*'|'!*'|'*LK*'|'x'|'!x') _alg="no password"; _h="-" ;;
        esac
        case "$_h" in
            '-') ;;
            '*'*) _alg="no password" ;;
            '$y$'*) _alg=yescrypt ;; '$gy$'*) _alg=gost-yescrypt ;; '$7$'*) _alg=scrypt ;; '$6$'*) _alg=SHA-512 ;; '$5$'*) _alg=SHA-256 ;;
            '$2a$'*|'$2b$'*|'$2y$'*) _alg=bcrypt ;; '$1$'*) _alg=MD5 ;; '$sha1$'*) _alg=SHA-1 ;; '$md5'*) _alg=MD5 ;;
            ??????????????) _alg="DES (crypt)" ;; *) _alg=other ;;
        esac
        _lk=no; case "$_hash" in '!'*|'*'*) _lk=yes ;; esac
        if [ -z "$_mx$_lc" ] && [ -n "$_sh" ]; then
            _f3=$(printf '%s' "$_sh" | cut -d: -f3); _f4=$(printf '%s' "$_sh" | cut -d: -f4); _f5=$(printf '%s' "$_sh" | cut -d: -f5)
            _f6=$(printf '%s' "$_sh" | cut -d: -f6); _f7=$(printf '%s' "$_sh" | cut -d: -f7); _f8=$(printf '%s' "$_sh" | cut -d: -f8)
            _d() { [ -n "$1" ] && date -u -d "@$(( $1 * 86400 ))" '+%Y-%m-%d' 2>/dev/null; }
            _lc=$( [ "$_f3" = 0 ] && echo "password must be changed" || _d "$_f3"); _mn=$_f4; _mx=$_f5; _wn=$_f6
            _pe=$( [ -n "$_f3" ] && [ -n "$_f5" ] && [ "$_f5" -lt 99999 ] 2>/dev/null && _d $(( _f3 + _f5 )) || echo never)
            _pi=$( [ -n "$_f7" ] && [ -n "$_f3" ] && [ -n "$_f5" ] && [ "$_f5" -lt 99999 ] 2>/dev/null && _d $(( _f3 + _f5 + _f7 )) || echo never)
            _ae=$( [ -n "$_f8" ] && _d "$_f8" || echo never)
        fi
        # status: expired password / expired account
        _stt="OK"
        _pee=$(epoch_of "$_pe"); _aee=$(epoch_of "$_ae")
        [ -n "$_pee" ] && [ "$_pee" -lt "$NOW_EPOCH" ] && _stt="Password expired"
        [ -n "$_aee" ] && [ "$_aee" -lt "$NOW_EPOCH" ] && _stt="Account expired"
        [ "$_lc" = "password must be changed" ] && _stt="Must change at next logon"
        [ "$_lk" = yes ] && _stt="Locked"
        [ "$_alg" = "empty (no password)" ] && _stt="Empty password"
        rec "$W/pwacct.tsv" "$_u" "$_alg" "$_lc" "$_mn" "$_mx" "$_wn" "$_pe" "$_pi" "$_ae" "$_stt" "$_src"
        case "$_alg" in MD5|SHA-1|"DES (crypt)"|SHA-256) [ "$_lk" = no ] && rec "$W/pwweak.tsv" "$_u" "$_alg" ;; esac
    done
}

# ====================================================================================== applications
appver() { rec "$W/app_comp.tsv" "$1" "$2" "$3" "$4" "$5"; }   # category name version state detail
first_ver() { grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1; }
collect_apps() {
    : > "$W/app_comp.tsv"; : > "$W/app_ctr.tsv"; : > "$W/app_web.tsv"; : > "$W/app_db.tsv"; : > "$W/app_certs.tsv"; : > "$W/app_issues.tsv"; : > "$W/app_k8s.tsv"; : > "$W/certpaths.txt"
    _issue() { rec "$W/app_issues.tsv" "$1" "$2" "$3"; }   # kind severity text
    # ---------------- containers
    DOCKER_PRESENT=no; DOCKER_RUNNING=no; DOCKER_API=""; DOCKER_LISTED=no; DOCKER_GROUP=""
    if have docker || have dockerd || [ -S /var/run/docker.sock ]; then
        DOCKER_PRESENT=yes; proc_running dockerd && DOCKER_RUNNING=yes
        _v=""; have docker && _v=$(T 15 docker version --format '{{.Server.Version}}' 2>/dev/null)
        [ -n "$_v" ] || { have dockerd && _v=$(dockerd --version 2>/dev/null | first_ver); }
        appver "Containers" "Docker Engine" "${_v:-?}" "$([ $DOCKER_RUNNING = yes ] && echo running || echo installed)" "socket $(fstat /var/run/docker.sock 2>/dev/null)"
        # API exposed on TCP (dockerd -H tcp://, daemon.json hosts, listening 2375/2376)
        _h=$(awk -F '\t' '$2=="dockerd" { print $6 }' "$W/procs.tsv" | grep -oE 'tcp://[^ ]+' | tr '\n' ' ')
        [ -r /etc/docker/daemon.json ] && _h="$_h$(grep -oE 'tcp://[^"]+' /etc/docker/daemon.json | tr '\n' ' ')"
        _p=$(awk -F '\t' '$1=="TCP" && ($3==2375 || $3==2376) && $4!="Loopback only" { print $3 }' "$W/ports.tsv" | tr '\n' ' ')
        if [ -n "$_h$_p" ]; then
            _tls=no; { awk -F '\t' '$2=="dockerd" { print $6 }' "$W/procs.tsv" | grep -q -- '--tlsverify' || grep -q '"tlsverify"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json 2>/dev/null; } && _tls=yes
            DOCKER_API="${_h}${_p:+ listening on $_p}"
            if [ "$_tls" = yes ]; then _issue api Medium "Docker API on TCP with TLS client verification: $DOCKER_API"; else _issue api Critical "Docker API on TCP without TLS client verification: $DOCKER_API (remote root access to the host)"; fi
        fi
        if [ -r /etc/docker/daemon.json ]; then
            for _k in userns-remap live-restore icc no-new-privileges log-driver; do _vv=$(grep -oE "\"$_k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|true|false)" /etc/docker/daemon.json | sed 's/.*:[[:space:]]*//; s/"//g'); appver "Containers" "daemon.json $_k" "" "${_vv:-not set}" ""; done
        fi
        DOCKER_LISTED=no
        if [ "$DOCKER_RUNNING" = yes ] && have docker && T 15 docker info >/dev/null 2>&1; then
            DOCKER_LISTED=yes
            T 20 docker ps -a --format '{{.ID}}' 2>/dev/null | head -60 > "$W/ctr_ids.txt"
            while read -r _id; do
                T 10 docker inspect --format '{{.Name}}	{{.Config.Image}}	{{.State.Status}}	{{.HostConfig.Privileged}}	{{.HostConfig.NetworkMode}}	{{.HostConfig.PidMode}}	{{.Config.User}}	{{range .Mounts}}{{.Source}}:{{.Destination}}:{{if .RW}}rw{{else}}ro{{end}} {{end}}	{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{end}}	{{.HostConfig.CapAdd}}	{{.HostConfig.SecurityOpt}}	{{.HostConfig.ReadonlyRootfs}}	{{.Created}}' "$_id" 2>/dev/null |
                    awk -F '\t' -v OFS='\t' '{ n=$1; sub(/^\//,"",n); u=($7=="" || $7=="0" || $7 ~ /^root/) ? "root" : $7; c=$10; gsub(/^\[|\]$/,"",c); s=$11; gsub(/^\[|\]$/,"",s)
                        risk=""; if ($4=="true") risk=risk "privileged; "; if ($5=="host") risk=risk "host network; "; if ($6=="host") risk=risk "host PID namespace; "
                        if ($8 ~ /docker\.sock|containerd\.sock|crio\.sock|podman\.sock/) risk=risk "container socket mounted; "; if ($8 ~ /(^| )\/:/) risk=risk "host root file system mounted; "
                        if ($8 ~ /(^| )\/(etc|root|proc|sys|boot|var\/lib)(\/[^: ]*)?:[^ ]*:rw/) risk=risk "sensitive host path mounted read-write; "
                        if (c ~ /SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH/) risk=risk "dangerous capability (" c "); "
                        if (s ~ /seccomp[:=]unconfined|apparmor[:=]unconfined|label[:=]disable/) risk=risk "security profile disabled; "
                        print "docker", n, $2, $3, u, $9, $8, c, $5, risk, substr($13,1,10) }' >> "$W/app_ctr.tsv"
            done < "$W/ctr_ids.txt"
        elif [ "$DOCKER_RUNNING" = yes ]; then err "Applications" "Docker is running but the Docker API is not accessible to this account (run as root): containers not listed."; fi
        _dg=$(awk -F: '$1=="docker" { print $4 }' /etc/group 2>/dev/null)
        [ -n "$_dg" ] && appver "Containers" "docker group members (root-equivalent)" "" "$_dg" ""
        DOCKER_GROUP=$_dg
        _sk=$(fstat /var/run/docker.sock 2>/dev/null); case "$_sk" in *6[6-7]" "*|?[0-7]6" "*) mode_o_w "${_sk%% *}" && _issue sock High "/var/run/docker.sock is writable by all users ($_sk)" ;; esac
    fi
    if have podman; then
        _v=$(T 15 podman --version 2>/dev/null | first_ver); appver "Containers" "Podman" "${_v:-?}" "installed" ""
        [ "$IS_ROOT" = 1 ] && T 20 podman ps -a --format '{{.Names}}	{{.Image}}	{{.Status}}	{{.Ports}}' 2>/dev/null | head -60 | awk -F '\t' -v OFS='\t' '{ print "podman", $1, $2, $3, "", $4, "", "", "", "", "" }' >> "$W/app_ctr.tsv"
    fi
    for _b in containerd crio cri-o lxd incus; do proc_running "$_b" && appver "Containers" "$_b" "$($_b --version 2>/dev/null | first_ver)" running ""; done
    have lxc && [ "$IS_ROOT" = 1 ] && T 15 lxc list --format csv -c ns 2>/dev/null | head -40 | awk -F, -v OFS='\t' '{ print "lxd", $1, "", $2, "", "", "", "", "", "", "" }' >> "$W/app_ctr.tsv"
    # Kubernetes node
    K8S=""
    for _b in kubelet k3s microk8s rke2; do { have "$_b" || proc_running "$_b"; } && K8S="${K8S}$_b "; done
    if [ -n "$K8S" ]; then
        _kv=""; have kubelet && _kv=$(kubelet --version 2>/dev/null | first_ver); have k3s && [ -z "$_kv" ] && _kv=$(k3s --version 2>/dev/null | first_ver)
        appver "Containers" "Kubernetes node ($K8S)" "${_kv:-?}" "$(proc_running 'kubelet|k3s|k3s-server|k3s-agent' && echo running || echo installed)" ""
        for _kc in /var/lib/kubelet/config.yaml /etc/rancher/k3s/config.yaml /var/snap/microk8s/current/args/kubelet; do
            [ -r "$_kc" ] || continue
            _an=$(awk '/anonymous:/{a=1} a && /enabled:/{ print $2; exit }' "$_kc"); _ro=$(awk '/^readOnlyPort:/{ print $2 }' "$_kc"); _az=$(awk '/^authorization:/{a=1} a && /mode:/{ print $2; exit }' "$_kc")
            rec "$W/app_k8s.tsv" "$_kc" "${_an:-default}" "${_ro:-default}" "${_az:-default}"
            [ "$_an" = true ] && _issue k8s High "kubelet anonymous authentication enabled ($_kc)"
            [ -n "$_ro" ] && [ "$_ro" != 0 ] && _issue k8s Medium "kubelet read-only port $_ro open ($_kc)"
            [ "$_az" = AlwaysAllow ] && _issue k8s High "kubelet authorization mode AlwaysAllow ($_kc)"
        done
        for _kf in /etc/kubernetes/admin.conf /etc/rancher/k3s/k3s.yaml /etc/rancher/rke2/rke2.yaml; do
            [ -e "$_kf" ] || continue; _m=$(fmode "$_kf"); mode_within "$_m" 600 || _issue k8s High "$_kf (cluster-admin credentials) is mode $_m"
        done
    fi

    # ---------------- web servers
    webrow() { rec "$W/app_web.tsv" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8"; }   # server version state ports tokens tls listing vhosts
    _webports() { awk -F '\t' -v re="^($1)$" '$6 ~ re && $1=="TCP" { print $3 }' "$W/ports.tsv" | sort -un | tr '\n' ' '; }
    if have nginx || [ -d /etc/nginx ]; then
        _v=$(nginx -v 2>&1 | first_ver); _st=$(proc_running nginx && echo running || echo installed)
        if [ "$IS_ROOT" = 1 ] && have nginx && T 20 nginx -T > "$W/nginx.raw" 2>/dev/null; then :; else cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null > "$W/nginx.raw"; fi
        sed -e 's/#.*//' "$W/nginx.raw" > "$W/nginx.cfg"
        _tk=$(grep -oE 'server_tokens[[:space:]]+[a-z]+' "$W/nginx.cfg" | awk '{ print $2 }' | sort -u | tr '\n' ' '); _tk=${_tk:-on (default)}
        _pr=$(grep -oE 'ssl_protocols[^;]+' "$W/nginx.cfg" | sed 's/ssl_protocols[[:space:]]*//' | sort -u | awk 'NF { o=o (o?" | ":"") $0 } END { print o }')
        _ai=$(grep -cE 'autoindex[[:space:]]+on' "$W/nginx.cfg")
        _vh=$(grep -oE 'server_name[^;]+' "$W/nginx.cfg" | sed 's/server_name[[:space:]]*//' | tr ' ' '\n' | awk 'NF && $0!="_" && !s[$0]++' | head -15 | tr '\n' ' ')
        webrow nginx "${_v:-?}" "$_st" "$(_webports nginx)" "server_tokens $_tk" "${_pr:-default (TLSv1.2 TLSv1.3 from 1.23)}" "$([ "$_ai" -gt 0 ] && echo "autoindex on ($_ai)" || echo off)" "$_vh"
        case "$_tk" in *on*) _issue tokens Low "nginx: server_tokens $_tk (version disclosed in headers and error pages)" ;; esac
        printf '%s' "$_pr" | grep -qE '(^|[ |])(SSLv3|TLSv1|TLSv1\.1)( |$)' && _issue tls Medium "nginx: ssl_protocols $_pr"
        [ "$_ai" -gt 0 ] && _issue listing Low "nginx: autoindex on ($_ai location(s))"
        grep -oE 'ssl_certificate[[:space:]]+[^;]+' "$W/nginx.cfg" | awk '{ gsub(/["\047]/,"",$2); print "nginx\t" $2 }' >> "$W/certpaths.txt"
    fi
    _ap=""; for _b in apache2 httpd; do have "$_b" && { _ap=$_b; break; }; [ -x "/usr/sbin/$_b" ] && { _ap=/usr/sbin/$_b; break; }; done
    if [ -n "$_ap" ] || [ -d /etc/apache2 ] || [ -d /etc/httpd ]; then
        _v=$(${_ap:-apache2} -v 2>/dev/null | first_ver); [ -n "$_v" ] || _v=$(pkg_version apache2); [ -n "$_v" ] || _v=$(pkg_version httpd)
        _st=$(proc_running 'apache2|httpd' && echo running || echo installed)
        cat /etc/apache2/apache2.conf /etc/apache2/ports.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/sites-enabled/* /etc/apache2/mods-enabled/*.conf \
            /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf /etc/httpd/conf.modules.d/*.conf 2>/dev/null | sed -e 's/^[[:space:]]*#.*//' > "$W/apache.cfg"
        _lastv() { grep -iE "^[[:space:]]*$1[[:space:]]" "$W/apache.cfg" | tail -1 | awk '{ $1=""; sub(/^ /,""); print }'; }
        _tk=$(_lastv ServerTokens); _sg=$(_lastv ServerSignature); _tr=$(_lastv TraceEnable)
        _pr=$(grep -iE '^[[:space:]]*SSLProtocol' "$W/apache.cfg" | awk '{ $1=""; sub(/^ /,""); print }' | sort -u | awk 'NF { o=o (o?" | ":"") $0 } END { print o }')
        _ix=$(grep -iE '^[[:space:]]*Options[[:space:]]' "$W/apache.cfg" | grep -viE '[-]Indexes' | grep -ciE '(^|[[:space:]+])Indexes')
        _aimod=no; { [ -e /etc/apache2/mods-enabled/autoindex.load ] || grep -qiE '^[[:space:]]*LoadModule[[:space:]]+autoindex_module' "$W/apache.cfg"; } && _aimod=yes
        _vh=$(grep -iE '^[[:space:]]*Server(Name|Alias)[[:space:]]' "$W/apache.cfg" | awk '{ for (i=2;i<=NF;i++) print $i }' | awk '!s[$0]++' | head -15 | tr '\n' ' ')
        webrow "Apache httpd" "${_v:-?}" "$_st" "$(_webports 'apache2|httpd')" "ServerTokens ${_tk:-Full (default)}, ServerSignature ${_sg:-Off (default)}, TraceEnable ${_tr:-On (default)}" "${_pr:-default (depends on the system crypto policy)}" "$([ "$_ix" -gt 0 ] && [ "$_aimod" = yes ] && echo "Options Indexes ($_ix)" || echo off)" "$_vh"
        case "${_tk:-Full}" in Prod|ProductOnly|prod) ;; *) _issue tokens Low "Apache: ServerTokens ${_tk:-Full (default)}" ;; esac
        case "${_tr:-On}" in [Oo]ff|extended) ;; *) _issue tokens Low "Apache: TraceEnable ${_tr:-On (default)} (HTTP TRACE allowed)" ;; esac
        printf '%s' "$_pr" | grep -qiE '(^|[ |+])(SSLv3|TLSv1|TLSv1\.1)( |$)' && _issue tls Medium "Apache: SSLProtocol $_pr"
        [ "$_ix" -gt 0 ] && [ "$_aimod" = yes ] && _issue listing Low "Apache: Options Indexes in $_ix block(s) with mod_autoindex enabled (directory listing)"
        grep -iE '^[[:space:]]*SSLCertificateFile' "$W/apache.cfg" | awk '{ gsub(/["\047]/,"",$2); print "Apache httpd\t" $2 }' >> "$W/certpaths.txt"
    fi
    for _ws in lighttpd caddy haproxy traefik; do
        { have "$_ws" || proc_running "$_ws"; } || continue
        webrow "$_ws" "$($_ws -v 2>/dev/null | first_ver)" "$(proc_running "$_ws" && echo running || echo installed)" "$(_webports "$_ws")" "" "" "" ""
    done
    _tc=$(awk -F '\t' '$1 ~ /^tomcat[0-9]*$/ { print $1 " " $2; exit }' "$W/pkgs.tsv")
    [ -n "$_tc" ] || _tc=$(for _d in /opt/*tomcat* /opt/tomcat/* /usr/share/tomcat*; do [ -r "$_d/RELEASE-NOTES" ] && grep -m1 -oE 'Apache Tomcat Version [0-9.]+' "$_d/RELEASE-NOTES" | sed 's/Apache Tomcat Version /tomcat /' && break; done 2>/dev/null)
    [ -n "$_tc" ] && webrow "Apache Tomcat" "$(printf '%s' "$_tc" | first_ver)" "$(proc_running java && grep -q catalina "$W/procs.tsv" && echo running || echo installed)" "$(_webports java)" "" "" "" ""
    # ---------------- databases and caches
    dbrow() { rec "$W/app_db.tsv" "$1" "$2" "$3" "$4" "$5" "$6"; }   # name version state ports exposure auth
    _pgd=$(ls -d /usr/lib/postgresql/[0-9]* /usr/pgsql-[0-9]* 2>/dev/null | sed 's#.*/##; s/pgsql-//' | sort -V | tr '\n' ' ')
    if [ -n "$_pgd" ] || have postgres || have postmaster; then
        _v=$(for _b in /usr/lib/postgresql/*/bin/postgres /usr/pgsql-*/bin/postgres $(command -v postgres 2>/dev/null); do [ -x "$_b" ] && "$_b" --version 2>/dev/null; done | first_ver)
        _hba=$(ls /etc/postgresql/*/*/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf 2>/dev/null)
        _cf=$(ls /etc/postgresql/*/*/postgresql.conf /var/lib/pgsql/data/postgresql.conf /var/lib/pgsql/*/data/postgresql.conf 2>/dev/null)
        _la=$(cfg_cat $_cf | awk -F= 'tolower($1) ~ /^listen_addresses/ { v=$2; sub(/#.*/,"",v); gsub(/[ \x27"]/,"",v); print v }' | tail -1)
        _pe=$(cfg_cat $_cf | awk -F= 'tolower($1) ~ /^password_encryption/ { v=$2; sub(/#.*/,"",v); gsub(/[ \x27"]/,"",v); print v }' | tail -1)
        _ssl=$(cfg_cat $_cf | awk -F= 'tolower($1) ~ /^ssl[ \t]*$/ { v=$2; sub(/#.*/,"",v); gsub(/[ \x27"]/,"",v); print v }' | tail -1)
        _auth="pg_hba: $(cfg_cat $_hba | awk '$1 ~ /^(local|host|hostssl|hostnossl)$/ { m[$NF]++ } END { for (k in m) printf "%s %d; ", k, m[k] }')password_encryption ${_pe:-scram-sha-256 (default)}; ssl ${_ssl:-off}"
        [ -z "$_hba" ] && [ "$IS_ROOT" != 1 ] && _auth="pg_hba.conf not readable (run as root)"
        dbrow PostgreSQL "${_v:-$_pgd}" "$(proc_running 'postgres|postmaster' && echo running || echo installed)" "$(_webports 'postgres|postmaster')" "listen_addresses ${_la:-localhost (default)}" "$_auth"
        _tr=$(cfg_cat $_hba | awk '$1 ~ /^host/ && $NF=="trust" && $4 !~ /^(127\.|::1|localhost|samehost)/ { print $1 " " $2 " " $3 " " $4 }' | head -3 | awk '{ o=o (o?"; ":"") $0 } END { print o }')
        [ -n "$_tr" ] && _issue db High "PostgreSQL: network connections accepted without password (trust): $_tr"
        _lt=$(cfg_cat $_hba | awk '($1=="local" || ($1 ~ /^host/ && $4 ~ /^(127\.|::1|localhost|samehost)/)) && $NF=="trust" { print $1 " " $2 " " $3 }' | head -3 | tr '\n' ';')
        [ -n "$_lt" ] && _issue db Medium "PostgreSQL: local connections without password (trust): $_lt"
        _cp=$(cfg_cat $_hba | awk '$1 ~ /^(host|local)/ && $NF=="password" { print $1 " " $2 " " $3 " " $4 }' | head -3 | tr '\n' ';')
        [ -n "$_cp" ] && _issue db Medium "PostgreSQL: clear-text password authentication: $_cp"
        cfg_cat $_cf | awk -F= 'tolower($1) ~ /^ssl_cert_file/ { v=$2; sub(/#.*/,"",v); gsub(/[ \x27"]/,"",v); print "PostgreSQL\t" v }' >> "$W/certpaths.txt"
    fi
    _my=""; for _b in mariadbd mysqld; do have "$_b" && { _my=$_b; break; }; [ -x "/usr/sbin/$_b" ] && { _my=/usr/sbin/$_b; break; }; [ -x "/usr/libexec/$_b" ] && { _my=/usr/libexec/$_b; break; }; done
    if [ -n "$_my" ]; then
        _vs=$("$_my" --version 2>/dev/null); _v=$(printf '%s' "$_vs" | grep -oE 'Ver [0-9.]+(-[0-9.]+)?(-MariaDB)?' | sed 's/Ver //'); _nm=MySQL; printf '%s' "$_vs" | grep -qi mariadb && _nm=MariaDB
        _v=$(printf '%s' "$_v" | sed 's/-MariaDB//; s/^[0-9.]*-//'); [ -n "$_v" ] || _v=$(printf '%s' "$_vs" | first_ver)
        _mc=$(cfg_cat /etc/mysql/my.cnf /etc/mysql/*.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf /etc/my.cnf.d/*.cnf)
        _ba=$(printf '%s\n' "$_mc" | awk -F= 'tolower($1) ~ /^bind[-_]address/ { gsub(/[ \t]/,"",$2); print $2 }' | tail -1)
        _sg=$(printf '%s\n' "$_mc" | grep -ciE '^skip[-_]grant[-_]tables')
        _li=$(printf '%s\n' "$_mc" | awk -F= 'tolower($1) ~ /^local[-_]infile/ { gsub(/[ \t]/,"",$2); print $2 }' | tail -1)
        dbrow "$_nm" "${_v:-?}" "$(proc_running 'mysqld|mariadbd' && echo running || echo installed)" "$(_webports 'mysqld|mariadbd')" "bind-address ${_ba:-default (all interfaces on MySQL 8 / MariaDB packages may differ)}" "skip-grant-tables $([ "$_sg" -gt 0 ] && echo SET || echo no); local_infile ${_li:-default}"
        [ "$_sg" -gt 0 ] && _issue db Critical "$_nm: skip-grant-tables is set (no authentication at all)"
    fi
    if have redis-server || [ -e /etc/redis/redis.conf ] || [ -e /etc/redis.conf ]; then
        _v=$(redis-server --version 2>/dev/null | grep -oE 'v=[0-9.]+' | cut -d= -f2)
        _rc=$(cfg_cat /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf 2>/dev/null)
        _bd=$(printf '%s\n' "$_rc" | awk '$1=="bind" { $1=""; sub(/^ /,""); print }' | tail -1); _pm=$(printf '%s\n' "$_rc" | awk '$1=="protected-mode" { print $2 }' | tail -1)
        _rp=no; printf '%s\n' "$_rc" | grep -qE '^requirepass[[:space:]]+[^[:space:]]' && _rp=yes; printf '%s\n' "$_rc" | grep -qE '^user[[:space:]]+default[[:space:]].*(on|>)' && _rp=acl
        [ -z "$_rc" ] && [ "$IS_ROOT" != 1 ] && _rp="unknown (config not readable)"
        dbrow Redis "${_v:-?}" "$(proc_running redis-server && echo running || echo installed)" "$(_webports redis-server)" "bind ${_bd:-all interfaces (not set)}; protected-mode ${_pm:-yes (default)}" "requirepass $_rp"
        _exp=no; printf '%s' "${_bd:-0.0.0.0}" | grep -qE '0\.0\.0\.0|\*|::([^1]|$)|[1-9][0-9]*\.[0-9]+\.[0-9]+\.[0-9]+' && ! printf '%s' "$_bd" | grep -qE '^(127\.0\.0\.1|-?::1|127\.0\.0\.1 -::1)( |$)$' && _exp=yes
        if [ "$_rp" = no ] && [ "$_exp" = yes ]; then
            [ "${_pm:-yes}" = no ] && _issue db High "Redis: listening on ${_bd:-all interfaces} without password and protected-mode off" || _issue db Medium "Redis: listening on ${_bd:-all interfaces} without password (protected-mode only blocks remote clients while no password and default bind)"
        fi
    fi
    if have mongod || [ -e /etc/mongod.conf ]; then
        _v=$(mongod --version 2>/dev/null | first_ver); _bi=$(awk '/bindIp:/{ print $2 }' /etc/mongod.conf 2>/dev/null | tail -1); _au=$(awk '/authorization:/{ print $2 }' /etc/mongod.conf 2>/dev/null | tail -1)
        dbrow MongoDB "${_v:-?}" "$(proc_running mongod && echo running || echo installed)" "$(_webports mongod)" "bindIp ${_bi:-127.0.0.1 (default)}" "authorization ${_au:-disabled (default)}"
        [ "${_au:-disabled}" != enabled ] && _issue db High "MongoDB: authorization ${_au:-disabled (default)} (no authentication)"
    fi
    if [ -r /etc/elasticsearch/elasticsearch.yml ] || proc_running elasticsearch; then
        _es=$(cfg_cat /etc/elasticsearch/elasticsearch.yml); _xs=$(printf '%s\n' "$_es" | awk -F: '$1 ~ /xpack.security.enabled/ { gsub(/ /,"",$2); print $2 }' | tail -1); _nh=$(printf '%s\n' "$_es" | awk -F: '$1 ~ /network.host/ { gsub(/ /,"",$2); print $2 }' | tail -1)
        dbrow Elasticsearch "$(pkg_version elasticsearch)" "$(proc_running java && echo running || echo installed)" "$(awk -F '\t' '$1=="TCP" && ($3==9200 || $3==9300) { print $3 }' "$W/ports.tsv" | tr '\n' ' ')" "network.host ${_nh:-localhost (default)}" "xpack.security.enabled ${_xs:-default}"
        [ "$_xs" = false ] && _issue db High "Elasticsearch: xpack.security.enabled false (no authentication)"
    fi
    { have memcached || proc_running memcached; } && dbrow memcached "$(memcached -V 2>/dev/null | first_ver)" "$(proc_running memcached && echo running || echo installed)" "$(_webports memcached)" "$(awk -F '\t' '$2=="memcached" { print $6 }' "$W/procs.tsv" | grep -oE '(-l|--listen=?) ?[^ ]+' | head -1)" "no authentication by default"
    # ---------------- runtimes
    for _p in /usr/bin/php[0-9].[0-9]* /usr/bin/php $(command -v php 2>/dev/null); do [ -x "$_p" ] && "$_p" -r 'echo PHP_VERSION;' 2>/dev/null && echo; done | awk 'NF && !s[$0]++' | while read -r _v; do appver "Runtimes" "PHP" "$_v" "installed" ""; done
    if have php || ls /etc/php/*/fpm/php.ini /etc/php.ini >/dev/null 2>&1; then
        for _ini in /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini /etc/php.ini; do
            [ -r "$_ini" ] || continue
            _g() { awk -F= -v k="$1" '{ a=$1; gsub(/[ \t]/,"",a) } a==k { v=$2; sub(/;.*/,"",v); gsub(/^[ \t"]+|[ \t"]+$/,"",v); x=v } END { print x }' "$_ini"; }
            _ep=$(_g expose_php); _de=$(_g display_errors); _au=$(_g allow_url_include); _df=$(_g disable_functions)
            appver "Runtimes" "php.ini ($_ini)" "" "expose_php ${_ep:-On}; display_errors ${_de:-default}; allow_url_include ${_au:-Off}; disable_functions $([ -n "$_df" ] && echo set || echo empty)" ""
            case "$_ep" in [Oo]n|1|'') _issue php Low "PHP $_ini: expose_php ${_ep:-On (default)} (version in X-Powered-By)" ;; esac
            case "$_de" in [Oo]n|1|stdout|stderr) _issue php Medium "PHP $_ini: display_errors $_de (errors shown to visitors)" ;; esac
            case "$_au" in [Oo]n|1) _issue php High "PHP $_ini: allow_url_include On (remote file inclusion)" ;; esac
        done
    fi
    for _p in /usr/bin/python3.[0-9]* /usr/local/bin/python3.[0-9]* /usr/bin/python2.[0-9]* /usr/bin/python2; do
        case "$_p" in *-config|*m-config|*[!0-9.]) case "$_p" in */python2) ;; *) continue ;; esac ;; esac
        [ -x "$_p" ] && "$_p" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null
    done | awk 'NF && !s[$0]++' | while read -r _v; do appver "Runtimes" "Python" "$_v" "installed" ""; done
    for _b in node nodejs; do have "$_b" && { _v=$($_b -v 2>/dev/null | tr -d v); [ -n "$_v" ] && appver "Runtimes" "Node.js" "$_v" "installed" ""; break; }; done
    have java && appver "Runtimes" "Java" "$(java -version 2>&1 | head -1 | grep -oE '"[^"]+"' | tr -d '"')" "installed" "$(java -version 2>&1 | head -2 | tail -1 | cut -c1-80)"
    have ruby && appver "Runtimes" "Ruby" "$(ruby -v 2>/dev/null | first_ver)" "installed" ""
    have go && appver "Runtimes" "Go" "$(go version 2>/dev/null | first_ver)" "installed" ""
    have dotnet && appver "Runtimes" ".NET" "$(dotnet --version 2>/dev/null)" "installed" ""
    # ---------------- TLS certificates used by the services (+ Let's Encrypt)
    for _c in /etc/letsencrypt/live/*/cert.pem; do [ -e "$_c" ] && printf "Let's Encrypt\t%s\n" "$_c" >> "$W/certpaths.txt"; done
    if have openssl; then
        awk -F '\t' 'NF==2 && !s[$2]++' "$W/certpaths.txt" | head -60 | while IFS="$TAB" read -r _svc _c; do
            [ -r "$_c" ] || { rec "$W/app_certs.tsv" "$_svc" "$_c" "" "" "" "" "" "not readable"; continue; }
            _sub=$(openssl x509 -in "$_c" -noout -subject 2>/dev/null | sed 's/^subject= *//'); [ -n "$_sub" ] || continue
            _iss=$(openssl x509 -in "$_c" -noout -issuer 2>/dev/null | sed 's/^issuer= *//'); _end=$(openssl x509 -in "$_c" -noout -enddate 2>/dev/null | sed 's/notAfter=//')
            _txt=$(openssl x509 -in "$_c" -noout -text 2>/dev/null); _bits=$(printf '%s\n' "$_txt" | grep -oE 'Public-Key: \([0-9]+ bit' | grep -oE '[0-9]+'); _alg=$(printf '%s\n' "$_txt" | awk -F': ' '/Signature Algorithm/ { print $2; exit }')
            _kt=RSA; printf '%s\n' "$_txt" | grep -q 'id-ecPublicKey\|ED25519' && _kt=EC
            if ! openssl x509 -in "$_c" -noout -checkend 0 >/dev/null 2>&1; then _cs=Expired; _issue cert High "$_svc certificate expired on $_end: $_c ($_sub)"
            elif ! openssl x509 -in "$_c" -noout -checkend 2592000 >/dev/null 2>&1; then _cs="Expires within 30 days"; _issue cert Medium "$_svc certificate expires on $_end: $_c"
            else _cs=Valid; fi
            [ "$_kt" = RSA ] && [ -n "$_bits" ] && [ "$_bits" -lt 2048 ] && _issue cert Medium "$_svc certificate key RSA $_bits bits (below 2048): $_c"
            printf '%s' "$_alg" | grep -qiE 'sha1|md5' && _issue cert Medium "$_svc certificate signed with $_alg: $_c"
            _self=no; [ "$_sub" = "$_iss" ] && _self=yes
            rec "$W/app_certs.tsv" "$_svc" "$_c" "$_sub" "$_iss" "$_end" "$_kt ${_bits:-?}" "$_alg" "$_cs$([ $_self = yes ] && echo ', self-signed')"
        done
    fi
}

# ====================================================================================== software end of life
# Upstream end of life of runtimes and servers (built-in table, December 2026). Distribution packages
# can keep receiving security backports after the upstream date: the finding says so.
sw_eol_date() {  # component major.minor -> YYYY-MM-DD, or "supported" while no end date is announced
    case "$1:$2" in
        PHP:4.*) echo 2008-08-07 ;; PHP:5.0) echo 2005-09-05 ;; PHP:5.1) echo 2006-08-24 ;; PHP:5.2) echo 2011-01-06 ;; PHP:5.3) echo 2014-08-14 ;; PHP:5.4) echo 2015-09-14 ;; PHP:5.5) echo 2016-07-21 ;; PHP:5.6) echo 2018-12-31 ;;
        PHP:7.0) echo 2019-01-10 ;; PHP:7.1) echo 2019-12-01 ;; PHP:7.2) echo 2020-11-30 ;; PHP:7.3) echo 2021-12-06 ;; PHP:7.4) echo 2022-11-28 ;;
        PHP:8.0) echo 2023-11-26 ;; PHP:8.1) echo 2025-12-31 ;; PHP:8.2) echo 2026-12-31 ;; PHP:8.3) echo 2027-12-31 ;; PHP:8.4) echo 2028-12-31 ;; PHP:8.5) echo 2029-12-31 ;; PHP:8.6) echo 2030-12-31 ;;
        Python:2.6) echo 2013-10-29 ;; Python:2.7) echo 2020-01-01 ;; Python:2.*) echo 2011-05-26 ;; Python:3.0) echo 2009-06-27 ;; Python:3.1) echo 2012-04-09 ;; Python:3.2) echo 2016-02-20 ;; Python:3.3) echo 2017-09-29 ;; Python:3.4) echo 2019-03-18 ;; Python:3.5) echo 2020-09-30 ;; Python:3.6) echo 2021-12-23 ;; Python:3.7) echo 2023-06-27 ;; Python:3.8) echo 2024-10-07 ;; Python:3.9) echo 2025-10-31 ;;
        Python:3.10) echo 2026-10-01 ;; Python:3.11) echo 2027-10-31 ;; Python:3.12) echo 2028-10-31 ;; Python:3.13) echo 2029-10-31 ;; Python:3.14) echo 2030-10-31 ;; Python:3.15) echo 2031-10-31 ;;
        Node.js:0.*) echo 2016-12-31 ;; Node.js:4) echo 2018-04-30 ;; Node.js:5) echo 2016-06-30 ;; Node.js:6) echo 2019-04-30 ;; Node.js:7) echo 2017-06-30 ;; Node.js:8) echo 2019-12-31 ;; Node.js:9) echo 2018-06-30 ;;
        Node.js:10) echo 2021-04-30 ;; Node.js:11) echo 2019-06-01 ;; Node.js:13) echo 2020-06-01 ;; Node.js:15) echo 2021-06-01 ;; Node.js:17) echo 2022-06-01 ;; Node.js:19) echo 2023-06-01 ;; Node.js:21) echo 2024-06-01 ;; Node.js:23) echo 2025-06-01 ;;
        Node.js:12) echo 2022-04-30 ;; Node.js:14) echo 2023-04-30 ;; Node.js:16) echo 2023-09-11 ;; Node.js:18) echo 2025-04-30 ;;
        Node.js:20) echo 2026-04-30 ;; Node.js:22) echo 2027-04-30 ;; Node.js:24) echo 2028-04-30 ;; Node.js:25) echo 2026-06-01 ;; Node.js:26) echo 2029-04-30 ;; Node.js:27) echo 2030-04-30 ;;
        PostgreSQL:8.0) echo 2010-10-01 ;; PostgreSQL:8.1) echo 2010-11-08 ;; PostgreSQL:8.2) echo 2011-12-05 ;; PostgreSQL:8.3) echo 2013-02-07 ;; PostgreSQL:8.4) echo 2014-07-24 ;; PostgreSQL:9.0) echo 2015-10-08 ;; PostgreSQL:9.1) echo 2016-10-27 ;; PostgreSQL:9.2) echo 2017-11-09 ;; PostgreSQL:9.3) echo 2018-11-08 ;; PostgreSQL:9.4) echo 2020-02-13 ;; PostgreSQL:9.5) echo 2021-02-11 ;; PostgreSQL:9.6) echo 2021-11-11 ;;
        PostgreSQL:10) echo 2022-11-10 ;; PostgreSQL:11) echo 2023-11-09 ;; PostgreSQL:12) echo 2024-11-21 ;; PostgreSQL:13) echo 2025-11-13 ;;
        PostgreSQL:14) echo 2026-11-12 ;; PostgreSQL:15) echo 2027-11-11 ;; PostgreSQL:16) echo 2028-11-09 ;; PostgreSQL:17) echo 2029-11-08 ;; PostgreSQL:18) echo 2030-11-14 ;; PostgreSQL:19) echo 2031-11-19 ;;
        MySQL:5.0) echo 2011-12-31 ;; MySQL:5.1) echo 2013-12-31 ;; MySQL:5.5) echo 2018-12-31 ;; MySQL:5.6) echo 2021-02-28 ;; MySQL:5.7) echo 2023-10-31 ;; MySQL:8.0) echo 2026-04-30 ;; MySQL:8.4) echo 2032-04-30 ;; MySQL:8.1) echo 2023-10-25 ;; MySQL:8.2) echo 2024-01-16 ;; MySQL:8.3) echo 2024-04-30 ;;
        MySQL:9.0) echo 2024-10-15 ;; MySQL:9.1) echo 2025-01-21 ;; MySQL:9.2) echo 2025-04-15 ;; MySQL:9.3) echo 2025-07-22 ;; MySQL:9.4) echo 2025-10-21 ;; MySQL:9.5) echo 2026-01-20 ;; MySQL:9.6) echo 2026-04-21 ;; MySQL:9.7) echo 2034-04-30 ;; MySQL:26.7) echo 2026-10-20 ;; MySQL:26.10) echo supported ;;
        MariaDB:10.3) echo 2023-05-25 ;; MariaDB:10.4) echo 2024-06-18 ;; MariaDB:10.5) echo 2025-06-24 ;; MariaDB:10.6) echo 2026-07-06 ;; MariaDB:10.11) echo 2028-02-16 ;; MariaDB:11.4) echo 2029-05-29 ;;
        MariaDB:10.7) echo 2023-02-09 ;; MariaDB:10.8) echo 2023-05-20 ;; MariaDB:10.9) echo 2023-08-22 ;; MariaDB:10.10) echo 2023-11-17 ;; MariaDB:11.0) echo 2024-06-06 ;; MariaDB:11.1) echo 2024-08-21 ;;
        MariaDB:11.2) echo 2024-11-21 ;; MariaDB:11.3) echo 2024-05-29 ;; MariaDB:11.5) echo 2024-11-21 ;; MariaDB:11.6) echo 2025-02-13 ;; MariaDB:11.7) echo 2025-05-12 ;; MariaDB:11.8) echo 2028-06-04 ;;
        MariaDB:12.0) echo 2025-11-18 ;; MariaDB:12.1) echo 2026-02-13 ;; MariaDB:12.2) echo 2026-05-28 ;; MariaDB:12.3) echo 2029-06-12 ;; MariaDB:13.0) echo 2026-12-31 ;; MariaDB:13.1) echo 2027-03-31 ;; MariaDB:13.2) echo 2027-06-30 ;;
        MariaDB:5.1) echo 2015-02-01 ;; MariaDB:5.2) echo 2015-11-10 ;; MariaDB:5.3) echo 2017-03-01 ;; MariaDB:5.5) echo 2020-04-11 ;; MariaDB:10.0) echo 2019-03-31 ;; MariaDB:10.1) echo 2020-10-17 ;; MariaDB:10.2) echo 2022-05-23 ;;
        "Apache Tomcat:7."*) echo 2021-03-31 ;; "Apache Tomcat:8.0") echo 2018-06-30 ;; "Apache Tomcat:8.5") echo 2024-03-31 ;; "Apache Tomcat:10.0") echo 2022-10-31 ;; "Apache Tomcat:9.0") echo 2027-03-31 ;;
        "Apache Tomcat:5."*) echo 2012-09-30 ;; "Apache Tomcat:6."*) echo 2016-12-31 ;; "Apache Tomcat:10.1"|"Apache Tomcat:11.0") echo supported ;;
        "Apache httpd:2.0") echo 2013-07-10 ;; "Apache httpd:2.2") echo 2018-01-01 ;; "Apache httpd:2.4") echo supported ;;
    esac
}
collect_sw_eol() {
    : > "$W/sweol.tsv"
    _add() {  # component version source
        _mm=$(printf '%s' "$2" | awk -F. '{ if (("'"$1"'" == "Node.js" && $1 > 0) || ("'"$1"'" == "PostgreSQL" && $1 >= 10)) print $1; else print $1 "." $2 }')
        _d=$(sw_eol_date "$1" "$_mm"); _st="Supported"; _left=""
        if [ "$_d" = supported ]; then _d="not announced"
        elif [ -n "$_d" ]; then _e=$(epoch_of "$_d"); _left=$(( (${_e:-0} - NOW_EPOCH) / 86400 )); [ "$_left" -lt 0 ] && _st="End of life"; [ "$_left" -ge 0 ] && [ "$_left" -lt 180 ] && _st="End of life within 6 months"
        else _st="Not in the table"; fi
        rec "$W/sweol.tsv" "$1" "$2" "$_mm" "${_d:-}" "$_st" "$3"
    }
    awk -F '\t' '$1=="Runtimes" && ($2=="PHP" || $2=="Python" || $2=="Node.js") { print $2 "\t" $3 }' "$W/app_comp.tsv" | while IFS="$TAB" read -r _c _v; do
        _bin=""; case "$_c" in PHP) _bin=$(ls /usr/bin/php"$(printf '%s' "$_v" | cut -d. -f1,2)" 2>/dev/null || command -v php) ;; Python) _bin=$(ls /usr/bin/python"$(printf '%s' "$_v" | cut -d. -f1,2)" /usr/local/bin/python"$(printf '%s' "$_v" | cut -d. -f1,2)" 2>/dev/null | head -1) ;; Node.js) _bin=$(command -v node || command -v nodejs) ;; esac
        _src="distribution package"; [ -n "$_bin" ] && { echo "$(readlink -f "$_bin" 2>/dev/null || echo "$_bin")" > "$W/swbin.txt"; owner_batch "$W/swbin.txt" "$W/swown.tsv"; [ -n "$(cut -f2 "$W/swown.tsv")" ] || _src="installed outside the package manager ($_bin)"; }
        _add "$_c" "$_v" "$_src"
    done
    awk -F '\t' '{ print $1 "\t" $2 }' "$W/app_db.tsv" | while IFS="$TAB" read -r _c _v; do case "$_c" in PostgreSQL|MySQL|MariaDB) [ -n "$_v" ] && _add "$_c" "$(printf '%s' "$_v" | awk '{ print $NF }')" "distribution or vendor package" ;; esac; done
    awk -F '\t' '$1=="Apache httpd" || $1=="Apache Tomcat" { print $1 "\t" $2 }' "$W/app_web.tsv" | while IFS="$TAB" read -r _c _v; do [ -n "$_v" ] && [ "$_v" != "?" ] && _add "$_c" "$_v" "package or manual install"; done
    # kernel build age (old kernel = no kernel update installed and booted)
    KERNEL_BUILD=""; KERNEL_AGE=""
    _uv=$(uname -v 2>/dev/null)
    _kd=$(printf '%s' "$_uv" | grep -oE '\(20[0-9]{2}-[0-9]{2}-[0-9]{2}\)' | tr -d '()' | tail -1)
    [ -n "$_kd" ] || _kd=$(printf '%s' "$_uv" | awk '{ for (i=1;i<=NF;i++) if ($i ~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/ && $(i+1) ~ /^[0-9]+$/) { y=$NF; print $i " " $(i+1) " " y; exit } }')
    if [ -n "$_kd" ]; then _ke=$(epoch_of "$_kd"); [ -n "$_ke" ] && { KERNEL_BUILD=$(date -d "@$_ke" +%Y-%m-%d 2>/dev/null); KERNEL_AGE=$(days_since_epoch "$_ke"); }; fi
}

# ====================================================================================== findings
run_findings_extra() {
    # ---------------- processes
    PC="Processes"
    _sus=$(awk -F '\t' '$15 ~ /reverse-shell|crypto-miner|memfd|kernel thread/ { f=$15; sub(/;$/,"",f); gsub(/;/,", ",f); print $1 " " ($5 != "" ? $5 : $4) " (" f ") " substr($14,1,80) }' "$W/proc_view.tsv" | joinl 6)
    _susc=$(awk -F '\t' '$15 ~ /reverse-shell|crypto-miner/' "$W/proc_view.tsv" | wc -l | tr -d ' ')
    if [ -n "$_sus" ]; then [ "$_susc" -gt 0 ] && _sev=Critical || _sev=High; _r="$_sus"; else _sev=Passed; _r="No reverse-shell, miner, in-memory or masquerading process pattern"; fi
    finding HA-2201 "$PC" "Suspicious processes (reverse shell, crypto miner, in-memory, fake kernel thread)" $_sev "$_r" "No such process" \
        "These patterns are typical of an intrusion: interactive remote shell, mining malware, fileless payload or a process hiding behind a kernel-thread name." \
        "Isolate the host from the network, preserve memory and disk evidence, then follow the incident response procedure (do not just kill the process)." \
        "ISO 27002:2022 5.24, 5.25, 8.7; CIS Controls v8 10.1, 17.4" "Process tree, binary hash and network connections of the process; incident ticket." \
        "Pattern matching on process names and command lines: a match is a lead to investigate, not a proof. Programs run from memory (memfd) are used by some legitimate tools (container runtimes, self-updating agents): identify the parent before concluding."
    _tw=$(awk -F '\t' '$15 ~ /user-writable|temporary folder/ { print $1 " " $4 " [" $2 "] " ($5 != "" ? $5 : substr($14,1,60)) }' "$W/proc_view.tsv" | joinl 8)
    _twr=$(awk -F '\t' '$15 ~ /user-writable|temporary folder/ && $3==0' "$W/proc_view.tsv" | wc -l | tr -d ' ')
    if [ -z "$_tw" ]; then _sev=Passed; _r="No process runs from /tmp, /dev/shm, /var/tmp or a home folder"; elif [ "$_twr" -gt 0 ]; then _sev=High; _r="$_tw"; else _sev=Medium; _r="$_tw"; fi
    finding HA-2202 "$PC" "Processes running from temporary or user-writable folders" $_sev "$_r" "Programs run from root-owned system folders" \
        "Malware and attacker tools are usually dropped in /tmp, /dev/shm or a home folder; such a program is also unmanaged and can be replaced by any user who can write there." \
        "Identify the owner and purpose of each process; remove unmanaged programs and mount /tmp and /dev/shm with noexec." \
        "ISO 27002:2022 8.7, 8.19; CIS Controls v8 2.5, 2.7" "Process list after remediation; /proc/<pid>/exe of the reviewed processes."
    _dl=$(awk -F '\t' '$7=="yes" && $5 !~ /memfd:/ && $15 != "this audit" { print $1 " " $4 " (" $5 ")" }' "$W/proc_view.tsv" | joinl 8)
    _dlt=$(awk -F '\t' '$7=="yes" && $5 !~ /memfd:/ && $5 ~ /^\/(tmp|var\/tmp|dev\/shm|home|root)\//' "$W/proc_view.tsv" | wc -l | tr -d ' ')
    if [ -z "$_dl" ]; then _sev=Passed; _r="No running process uses a deleted executable"; elif [ "$_dlt" -gt 0 ]; then _sev=High; _r="$_dl"; else _sev=Low; _r="$_dl (usually a program updated without a restart)"; fi
    finding HA-2203 "$PC" "Processes whose executable file was deleted" $_sev "$_r" "Every process runs from an existing file" \
        "After an update, the old (vulnerable) code keeps running until the service restarts; a deleted binary in a temporary folder is a classic anti-forensics trick." \
        "Restart the services that were updated (needrestart / needs-restarting); investigate any deleted binary outside system folders." \
        "ISO 27002:2022 8.8, 8.7; CIS Controls v8 7.3" "needrestart -b / needs-restarting output after the restart."
    _np=$(awk -F '\t' '$3==0 && $5!="" && $6=="" && $12!="yes" && $5 !~ /^\/(proc|memfd)/ { print $5 }' "$W/proc_view.tsv" | sort -u)
    _npn=$(printf '%s' "$_np" | awk 'NF' | wc -l | tr -d ' ')
    if [ "$PKG" = none ]; then _sev=Info; _r="No package manager: ownership not checked"
    elif [ "$_npn" -gt 0 ]; then _sev=Low; _r="$_npn program(s): $(printf '%s\n' "$_np" | joinl 10)"
    else _sev=Passed; _r="Every process running as root belongs to an installed package"; fi
    finding HA-2204 "$PC" "Root processes not installed by the package manager" $_sev "$_r" "Root programs come from packages (or are documented: agents in /opt, custom services)" \
        "Software outside the package manager is not covered by patching and package integrity checks; it may also be an implant." \
        "Inventory each program with its owner and update process; remove what is not needed." \
        "ISO 27002:2022 5.9, 8.19; CIS Controls v8 2.1, 2.3" "Software inventory entry for each program."
    finding HA-2205 "$PC" "Running processes (inventory)" Info "$PROC_TOTAL process(es), $PROC_KTHREADS kernel thread(s); by user: $(head -6 "$W/proc_byuser.tsv" | awk -F '\t' '{ printf "%s%s %d", (NR>1?", ":""), $1, $2 }')" \
        "Every long-running process is expected for the host's role" "Unknown processes are an unmanaged attack surface." \
        "Compare the list with the host's documented role and services." "ISO 27002:2022 8.9; CIS Controls v8 2.1" "Process list reviewed by the system owner."

    # ---------------- directory services
    DS="Directory services"
    if [ "$DIR_JOINED" = yes ] || [ -n "$DIR_TYPE" ]; then
        finding HA-1201 "$DS" "Directory integration (AD / LDAP / FreeIPA)" Info "${DIR_TYPE:-?} ${DIR_DOMAIN:+- $DIR_DOMAIN }via ${DIR_CLIENT:-?}; joined: $DIR_JOINED; servers: ${DIR_SERVERS:-not set}; logon: ${DIR_ACCESS:-not determined}" \
            "Directory integration documented; logon limited to the groups that need this host" "Directory accounts extend the attack surface of the host to the whole domain." \
            "Document the integration; restrict logon to named groups (realm permit -g, simple_allow_groups, HBAC)." "ISO 27002:2022 5.15, 5.16, 8.2; CIS Controls v8 5.6, 6.7" "realm list; sssd.conf [domain] section."
        _c=$(awk -F '\t' '$1=="cleartext" { print $2 }' "$W/dir_issues.tsv" | joinl 4)
        if [ -n "$_c" ]; then _sev=High; _r="$_c"; else _sev=Passed; _r="No LDAP connection without TLS"; fi
        finding HA-1202 "$DS" "LDAP traffic without encryption" $_sev "$_r" "ldaps:// or StartTLS for every LDAP connection" \
            "Directory queries (and simple binds) travel in clear text: account data and bind credentials can be read or altered on the network." \
            "Use ldaps:// or set ldap_id_use_start_tls = true (sssd) / ssl start_tls (nslcd); with AD prefer the ad provider (Kerberos + signing)." \
            "ISO 27002:2022 8.20, 8.24; CIS Controls v8 3.10" "sssd.conf / nslcd.conf after remediation; LDAP traffic capture showing TLS."
        _c=$(awk -F '\t' '$1=="nocertcheck" { print $2 }' "$W/dir_issues.tsv" | joinl 4)
        if [ -n "$_c" ]; then _sev=High; _r="$_c"; else _sev=Passed; _r="Directory server certificates are verified"; fi
        finding HA-1203 "$DS" "Directory server certificate not verified" $_sev "$_r" "tls_reqcert = demand / hard with the directory CA installed" \
            "Without certificate verification, an attacker on the network can impersonate the directory and accept any password." \
            "Install the directory CA and set ldap_tls_reqcert = demand (sssd), tls_reqcert demand (nslcd), TLS_REQCERT demand (ldap.conf)." \
            "ISO 27002:2022 8.20, 8.24; CIS Controls v8 3.10" "Configuration after remediation."
        _c=$(awk -F '\t' '$1=="allusers" { print $2 }' "$W/dir_issues.tsv" | joinl 4)
        printf '%s' "$DIR_ACCESS" | grep -q 'allow-any-login' && _c="${_c:+$_c; }realm login-policy allow-any-login"
        if [ -n "$_c" ]; then _sev=Medium; _r="$_c"; else _sev=Passed; _r="Logon limited ($DIR_ACCESS)"; fi
        finding HA-1204 "$DS" "Every directory account can log on to this host" $_sev "$_r" "Logon limited to the groups that administer or use this host" \
            "Any domain account (including a compromised user or a service account) can open a session on this server." \
            "realm deny --all then realm permit -g <group>; or access_provider = simple with simple_allow_groups; keep ad_gpo_access_control = enforcing." \
            "ISO 27002:2022 5.15, 8.2; CIS Controls v8 6.8" "realm list (login-policy / permitted-groups); sssd.conf."
        _ds=$(awk -F '\t' '{ print $1 " -> " $2 " (" $5 ")" }' "$W/dir_sudo.tsv" | joinl 6)
        _dsn=$(awk -F '\t' '$3=="yes"' "$W/dir_sudo.tsv" | wc -l | tr -d ' ')
        if [ -n "$_ds" ]; then [ "$_dsn" -gt 0 ] && _sev=Medium || _sev=Info; _r="$_ds"; else _sev=Passed; _r="No directory group in the local sudoers"; fi
        finding HA-1205 "$DS" "Directory groups with sudo rights" $_sev "$_r" "Named administration group, password required, commands limited where possible" \
            "Membership of a directory group is managed outside this host: anyone added to the group in AD becomes root here." \
            "Use a dedicated admin group per server class, require the password (no NOPASSWD), review its membership in the directory." \
            "ISO 27002:2022 5.15, 8.2; CIS Controls v8 5.4, 6.8" "sudoers.d rule and directory group membership export."
        _c=$(awk -F '\t' '$1=="cache" { print $2 }' "$W/dir_issues.tsv" | joinl 2)
        if [ -n "$_c" ]; then _sev=Low; _r="$_c"; else _sev=Passed; _r="Offline credentials limited or not cached"; fi
        finding HA-1206 "$DS" "Cached directory credentials never expire" $_sev "$_r" "offline_credentials_expiration set (e.g. 1 to 7 days)" \
            "A disabled or changed directory account can keep logging on with its old password while the host is offline from the domain." \
            "Set offline_credentials_expiration in the [pam] section of sssd.conf." "ISO 27002:2022 5.18, 8.5; CIS Controls v8 5.3" "sssd.conf [pam] section."
        _c=$(awk -F '\t' '$1=="keyperm" || $1=="bindpw" || $1=="down" { print $2 }' "$W/dir_issues.tsv" | joinl 4)
        _ch=$(awk -F '\t' '$1=="keyperm"' "$W/dir_issues.tsv" | wc -l | tr -d ' ')
        if [ -n "$_c" ]; then [ "$_ch" -gt 0 ] && _sev=High || _sev=Medium; _r="$_c"; else _sev=Passed; _r="keytab and directory client configuration protected, client running"; fi
        finding HA-1207 "$DS" "Directory client secrets and service health (keytab, sssd.conf, bind password)" $_sev "$_r" "keytab and sssd.conf 0600 root; no bind password in clear text; client running" \
            "The machine keytab or a bind password lets anyone who reads it authenticate to the directory as this computer or service account." \
            "chmod 600 the files, move bind credentials to Kerberos / keytab-based authentication, restart sssd and check its logs." \
            "ISO 27002:2022 5.17, 8.5; CIS Controls v8 3.11" "ls -l of the files; systemctl status sssd."
    else
        finding HA-1201 "$DS" "Directory integration (AD / LDAP / FreeIPA)" Info "No directory integration detected (local accounts only)" "Documented choice: local accounts or directory integration" \
            "Local-only accounts must be managed and reviewed on every host." "With many servers, centralise identities (AD / FreeIPA) and keep local accounts for break-glass only." \
            "ISO 27002:2022 5.16; CIS Controls v8 5.6, 6.7" "Account management procedure."
    fi

    # ---------------- password policy (consolidated) and per-account checks
    _wk=$(awk -F '\t' '$5=="Weak" { print $2 " = " $3 " (expected " $4 ")" }' "$W/pwpol.tsv" | joinl 10)
    if [ "$PW_NULLOK" = yes ] || { [ "$PW_MOD" = none ] && [ "$PW_LOCK" = none ]; }; then _sev=High
    elif [ "$PW_WEAK" -ge 3 ]; then _sev=Medium; elif [ "$PW_WEAK" -ge 1 ]; then _sev=Low; else _sev=Passed; fi
    finding HA-1010 Accounts "Password and lockout policy" $_sev "$([ -n "$_wk" ] && echo "$PW_WEAK weak setting(s): $_wk" || echo 'Policy meets the expected values')" \
        "Length 14+, 3 character classes, lockout after 5 failures for 15 min, history 5+, max age 365 days, SHA-512 / yescrypt, no nullok" \
        "A weak policy makes passwords easy to guess or crack and lets brute force run without being stopped." \
        "Configure pam_pwquality (minlen=14 minclass=3 enforce_for_root), pam_faillock (deny=5 unlock_time=900), pam_pwhistory (remember=5), login.defs ageing; apply ageing to existing accounts with chage." \
        "ISO 27002:2022 5.17, 8.5; CIS Controls v8 5.2; CIS Linux section 5" "/etc/security/pwquality.conf, faillock.conf, PAM files and chage -l output." \
        "login.defs values only apply to accounts created afterwards: the per-account values (chage -l) are in the Accounts view."
    _wh=$(awk -F '\t' '{ print $1 " (" $2 ")" }' "$W/pwweak.tsv" | joinl 10)
    _whh=$(awk -F '\t' '$2 ~ /MD5|DES|SHA-1/' "$W/pwweak.tsv" | wc -l | tr -d ' ')
    if [ "$SHADOW_OK" != 1 ]; then _sev=Info; _r="/etc/shadow not readable (run as root)"
    elif [ -n "$_wh" ]; then [ "$_whh" -gt 0 ] && _sev=High || _sev=Low; _r="$_wh"; else _sev=Passed; _r="All usable passwords use yescrypt, SHA-512 or bcrypt"; fi
    finding HA-1011 Accounts "Passwords stored with a weak hash (MD5, DES, SHA-1, SHA-256)" $_sev "$_r" "yescrypt or SHA-512 (re-hashed at the next password change)" \
        "Weak or fast hashes are cracked quickly if /etc/shadow is ever copied." \
        "Set the hashing method (ENCRYPT_METHOD / pam_unix) to yescrypt or SHA512, then force a password change for these accounts (chage -d 0)." \
        "ISO 27002:2022 5.17, 8.24; CIS Controls v8 3.11" "Hash prefixes in /etc/shadow after the change (\$y\$ or \$6\$)."
    _ex=$(awk -F '\t' '$10=="Password expired" || $10=="Account expired" { print $1 " (" $10 ")" }' "$W/pwacct.tsv" | joinl 10)
    _exk=$(awk -F '\t' 'NR==FNR { if ($10=="Password expired" || $10=="Account expired") e[$1]=1; next } ($1 in e) && $16>0 { print $1 }' "$W/pwacct.tsv" "$W/accounts.tsv" | joinl 5)
    if [ -z "$_ex" ]; then _sev=Passed; _r="No expired password or account"; elif [ -n "$_exk" ]; then _sev=Medium; _r="$_ex; still has SSH keys: $_exk"; else _sev=Low; _r="$_ex"; fi
    finding HA-1012 Accounts "Accounts with an expired password or past their expiry date" $_sev "$_r" "Expired accounts are locked or removed" \
        "Password expiry does not block SSH key logons: an expired account with keys stays usable." \
        "Remove or lock the accounts (usermod -L -e 1) and delete their SSH keys; renew the password if the account is still needed." \
        "ISO 27002:2022 5.18; CIS Controls v8 5.3" "chage -l output after remediation."

    # ---------------- end of life (software and kernel)
    _eolw=$(awk -F '\t' '$5 ~ /^End of life/ { print $1 " " $2 " (" $5 ($4 != "" ? " " $4 : "") "; " $6 ")" }' "$W/sweol.tsv" | joinl 8)
    _eolm=$(awk -F '\t' '$5=="End of life" && $6 !~ /^distribution/' "$W/sweol.tsv" | wc -l | tr -d ' ')
    _eolx=$(awk -F '\t' '$5=="End of life"' "$W/sweol.tsv" | wc -l | tr -d ' ')
    if [ -z "$_eolw" ]; then _sev=Passed; _r="No end-of-life runtime or server found ($(awk -F '\t' '{ printf "%s%s %s", (NR>1?", ":""), $1, $2 }' "$W/sweol.tsv"))"
    elif [ "$_eolm" -gt 0 ] || [ "$OS_EOL_STATUS" = eol ]; then _sev=High; _r="$_eolw"
    elif [ "$_eolx" -gt 0 ] && [ "$OS_EOL_STATUS" != supported ]; then _sev=Medium; _r="$_eolw"
    else _sev=Low; _r="$_eolw (distribution packages on a supported release: usually still patched by the distribution)"; fi
    finding HA-3107 "Installed software" "End-of-life runtimes and servers (PHP, Python, Node.js, PostgreSQL, MySQL, MariaDB, Tomcat, Apache)" $_sev "$_r" "Versions supported upstream, or by the distribution for its packaged version" \
        "Once a version is end of life, new vulnerabilities in it are no longer fixed upstream; applications built on it inherit them." \
        "Plan the upgrade of each component; for distribution packages, confirm in the distribution security tracker that the version still receives fixes." \
        "ISO 27002:2022 8.8, 5.37; CIS Controls v8 2.2, 16.4" "Version list after upgrade; vendor support statement." \
        "Upstream end-of-life dates from a built-in table (December 2026). Distribution packages (e.g. Python 3.10 on Ubuntu 22.04) can be patched by the distribution after the upstream date."
    if [ -n "$CONTAINER" ]; then _sev=Info; _r="Container: the kernel belongs to the host"
    elif [ -z "$KERNEL_AGE" ]; then _sev=Info; _r="Kernel build date not readable ($KERNEL)"
    elif [ "$KERNEL_AGE" -gt 365 ]; then _sev=Medium; _r="Kernel $KERNEL built on $KERNEL_BUILD ($KERNEL_AGE days ago)"
    elif [ "$KERNEL_AGE" -gt 180 ]; then _sev=Low; _r="Kernel $KERNEL built on $KERNEL_BUILD ($KERNEL_AGE days ago)"
    else _sev=Passed; _r="Kernel $KERNEL built on $KERNEL_BUILD ($KERNEL_AGE days ago)"; fi
    finding HA-3108 "Updates & lifecycle" "Age of the running kernel" $_sev "$_r" "Kernel updated and rebooted at least every 6 months (or live-patched)" \
        "An old running kernel means kernel updates were not installed or the host was not rebooted: local privilege-escalation fixes are missing." \
        "Install the latest kernel of the distribution and reboot in a maintenance window, or use live patching (Livepatch, kpatch)." \
        "ISO 27002:2022 8.8; CIS Controls v8 7.3, 7.4" "uname -a after the reboot."

    # ---------------- applications and containers
    AP="Applications & containers"
    _ctrn=$(awk 'NF' "$W/app_ctr.tsv" | wc -l | tr -d ' '); _ctrr=$(awk -F '\t' 'tolower($4) ~ /^(running|up)/' "$W/app_ctr.tsv" | wc -l | tr -d ' ')
    _plat=$(awk -F '\t' '$1=="Containers" && $3!="" { print $2 " " $3 " (" $4 ")" }' "$W/app_comp.tsv" | joinl 6)
    _web=$(awk -F '\t' '{ print $1 " " $2 " (" $3 ")" }' "$W/app_web.tsv" | joinl 6); _db=$(awk -F '\t' '{ print $1 " " $2 " (" $3 ")" }' "$W/app_db.tsv" | joinl 6)
    finding HA-7001 "$AP" "Applications, containers and web services (inventory)" Info "Containers: ${_plat:-none}$( [ "$_ctrn" -gt 0 ] && echo " - $_ctrn container(s), $_ctrr running"). Web: ${_web:-none}. Databases / caches: ${_db:-none}." \
        "Each application component is known, owned and patched" "Application layers (web servers, databases, containers) are the most exposed part of a server and are often outside the OS patch process." \
        "Keep this inventory in the CMDB with an owner and an update procedure for each component." "ISO 27002:2022 5.9, 8.8; CIS Controls v8 2.1" "CMDB entries; patch records."
    _c=$(awk -F '\t' '$1=="api" { print $3 }' "$W/app_issues.tsv" | joinl 2); _cs=$(awk -F '\t' '$1=="api" { print $2; exit }' "$W/app_issues.tsv")
    _sk=$(awk -F '\t' '$1=="sock" { print $3 }' "$W/app_issues.tsv" | joinl 2)
    _dgu=$(printf '%s' "${DOCKER_GROUP:-}" | tr ',' ' ')
    if [ -n "$_c" ]; then _sev=$_cs; _r="$_c"; elif [ -n "$_sk" ]; then _sev=High; _r="$_sk"; elif [ -n "$_dgu" ]; then _sev=Medium; _r="docker group members (equivalent to root): $_dgu"
    elif [ "$DOCKER_PRESENT" = yes ]; then _sev=Passed; _r="Docker API on the local socket only, no member in the docker group"; else _sev=Passed; _r="Docker not installed"; fi
    [ -n "$_dgu" ] && [ -n "$_c$_sk" ] && _r="$_r; docker group members (root-equivalent): $_dgu"
    finding HA-7002 "$AP" "Docker daemon access (TCP API, socket, docker group)" $_sev "$_r" "API on the local socket only; docker group limited to administrators (or rootless Docker)" \
        "Access to the Docker API is root access to the host: a member of the docker group or anyone reaching an unprotected TCP API can mount / and take over the server." \
        "Remove the TCP listener (or enforce mutual TLS), empty the docker group of non-administrators, consider rootless Docker or Podman." \
        "ISO 27002:2022 8.2, 8.20; CIS Docker Benchmark 1.1, 2.x; CIS Controls v8 5.4" "getent group docker; dockerd command line and daemon.json."
    _pc=$(awk -F '\t' '$10!="" { print $2 " (" $10 ")" }' "$W/app_ctr.tsv" | sed 's/; )/)/' | joinl 6)
    _pcn=$(awk -F '\t' '$10 ~ /privileged|socket|root file system/' "$W/app_ctr.tsv" | wc -l | tr -d ' ')
    if [ "$DOCKER_PRESENT" != yes ] && [ "$_ctrn" = 0 ]; then _sev=Passed; _r="No container"
    elif [ -n "$_pc" ]; then [ "$_pcn" -gt 0 ] && _sev=High || _sev=Medium; _r="$_pc"
    elif [ "$_ctrn" -gt 0 ]; then _sev=Passed; _r="$_ctrn container(s), none privileged or with host access"
    elif [ "$DOCKER_LISTED" = yes ] || [ "$DOCKER_RUNNING" != yes ]; then _sev=Passed; _r="No container on this host"
    else _sev=Info; _r="Containers not listed (Docker API not accessible to this account)"; fi
    _rt=$(awk -F '\t' '$1=="docker" && $5=="root" && tolower($4) ~ /^running/ { print $2 }' "$W/app_ctr.tsv" | joinl 6)
    [ -n "$_rt" ] && _r="$_r. Running as root inside the container: $_rt"
    finding HA-7003 "$AP" "Containers with privileged access to the host" $_sev "$_r" "No privileged container, no container socket or host root mount, non-root user, default seccomp / AppArmor" \
        "A privileged container or one with the Docker socket or the host file system mounted can escape to the host as root." \
        "Remove --privileged and host mounts, drop capabilities, run as a non-root user, keep the default security profiles; use a runtime security tool for exceptions." \
        "ISO 27002:2022 8.9, 8.2; CIS Docker Benchmark 5.x; CIS Controls v8 4.1" "docker inspect of each container after remediation."
    _c=$(awk -F '\t' '$1=="k8s" { print $3 }' "$W/app_issues.tsv" | joinl 4)
    if [ -n "$K8S" ]; then
        if [ -n "$_c" ]; then _sev=High; _r="$_c"; else _sev=Passed; _r="kubelet authentication and authorization restricted ($K8S)"; fi
        finding HA-7004 "$AP" "Kubernetes node (kubelet) access controls" $_sev "$_r" "anonymous auth disabled, authorization Webhook, read-only port 0, admin kubeconfig 0600" \
            "An open kubelet lets anyone on the network run commands in every pod of the node." \
            "Set authentication.anonymous.enabled=false, authorization.mode=Webhook, readOnlyPort=0; protect the admin kubeconfig." \
            "ISO 27002:2022 8.2, 8.9; CIS Kubernetes Benchmark 4.2" "kubelet config.yaml after remediation."
    fi
    _c=$(awk -F '\t' '$1=="tokens" { print $3 }' "$W/app_issues.tsv" | joinl 4)
    if [ ! -s "$W/app_web.tsv" ]; then _sev=Passed; _r="No web server"; elif [ -n "$_c" ]; then _sev=Low; _r="$_c"; else _sev=Passed; _r="Version not disclosed, TRACE disabled"; fi
    finding HA-7010 "$AP" "Web server information disclosure (version banner, TRACE)" $_sev "$_r" "nginx server_tokens off; Apache ServerTokens Prod, ServerSignature Off, TraceEnable Off" \
        "Version banners help attackers pick exploits; TRACE can be abused for cross-site tracing." \
        "Set server_tokens off (nginx) or ServerTokens Prod / ServerSignature Off / TraceEnable Off (Apache), then reload." \
        "ISO 27002:2022 8.9, 8.26; CIS NGINX / Apache Benchmarks" "curl -I output showing a generic Server header."
    _c=$(awk -F '\t' '$1=="tls" { print $3 }' "$W/app_issues.tsv" | joinl 4)
    if [ ! -s "$W/app_web.tsv" ]; then _sev=Passed; _r="No web server"; elif [ -n "$_c" ]; then _sev=Medium; _r="$_c"; else _sev=Passed; _r="No legacy TLS protocol explicitly enabled"; fi
    finding HA-7011 "$AP" "Legacy TLS protocols enabled on web servers (SSLv3, TLS 1.0, TLS 1.1)" $_sev "$_r" "TLS 1.2 and TLS 1.3 only" \
        "Legacy protocols have known weaknesses (POODLE, BEAST) and are refused by current security baselines (PCI DSS, ANSSI, BSI)." \
        "Set ssl_protocols TLSv1.2 TLSv1.3 (nginx) / SSLProtocol -all +TLSv1.2 +TLSv1.3 (Apache)." \
        "ISO 27002:2022 8.24; CIS Controls v8 3.10; PCI DSS v4 4.2.1" "testssl.sh or sslscan report." \
        "Only settings written in the configuration are judged; the effective protocol set also depends on the system crypto policy: confirm with a TLS scan."
    _c=$(awk -F '\t' '$1=="listing" { print $3 }' "$W/app_issues.tsv" | joinl 4)
    if [ ! -s "$W/app_web.tsv" ]; then _sev=Passed; _r="No web server"; elif [ -n "$_c" ]; then _sev=Low; _r="$_c"; else _sev=Passed; _r="Directory listing disabled"; fi
    finding HA-7012 "$AP" "Directory listing enabled on web servers" $_sev "$_r" "autoindex off / Options -Indexes" \
        "Listing folders exposes backup files, scripts and configuration that were not meant to be published." \
        "Remove Indexes from Options (Apache) or set autoindex off (nginx); disable mod_autoindex if unused." \
        "ISO 27002:2022 8.9, 8.26" "Web request on a folder without index returning 403 / 404."
    _c=$(awk -F '\t' '$1=="cert" { print $3 }' "$W/app_issues.tsv" | joinl 4); _ch=$(awk -F '\t' '$1=="cert" && $2=="High"' "$W/app_issues.tsv" | wc -l | tr -d ' ')
    if [ ! -s "$W/app_certs.tsv" ]; then _sev=Passed; _r="No TLS certificate configured in the detected services"; elif [ -n "$_c" ]; then [ "$_ch" -gt 0 ] && _sev=High || _sev=Medium; _r="$_c"; else _sev=Passed; _r="$(wc -l < "$W/app_certs.tsv" | tr -d ' ') certificate(s), all valid for more than 30 days with strong keys"; fi
    finding HA-7013 "$AP" "TLS certificates expired, expiring or weak" $_sev "$_r" "Valid for more than 30 days, RSA 2048+ or ECDSA, SHA-256 signature, issued by a trusted CA" \
        "Expired or weak certificates break services or train users to accept warnings, which opens the door to interception." \
        "Renew the certificate (ideally automated: certbot / ACME), use 2048-bit RSA or ECDSA keys with SHA-256 signatures." \
        "ISO 27002:2022 8.24, 5.37; CIS Controls v8 3.10" "openssl x509 -enddate output of the renewed certificate."
    _c=$(awk -F '\t' '$1=="db" { print $3 }' "$W/app_issues.tsv" | joinl 5)
    _cs=$(awk -F '\t' '$1=="db" { print $2 }' "$W/app_issues.tsv" | awk '{ r=($0=="Critical")?4:($0=="High")?3:($0=="Medium")?2:1; if (r>m) { m=r; s=$0 } } END { print s }')
    if [ ! -s "$W/app_db.tsv" ]; then _sev=Passed; _r="No database or cache server"; elif [ -n "$_c" ]; then _sev=$_cs; _r="$_c"; else _sev=Passed; _r="Authentication required on the detected databases and caches"; fi
    finding HA-7014 "$AP" "Databases and caches without proper authentication" $_sev "$_r" "Password / certificate authentication for every connection, bound to the needed interfaces only" \
        "A database reachable without authentication gives direct access to (and control over) the application data." \
        "PostgreSQL: replace trust / password by scram-sha-256 in pg_hba.conf; Redis: set requirepass or ACL users and bind to localhost; MongoDB: security.authorization enabled; MySQL: remove skip-grant-tables." \
        "ISO 27002:2022 8.3, 8.5, 8.20; CIS PostgreSQL / Redis / MongoDB Benchmarks" "Configuration files after remediation; connection attempt without credentials refused."
    _c=$(awk -F '\t' '$1=="php" { print $3 }' "$W/app_issues.tsv" | joinl 4)
    _cs=$(awk -F '\t' '$1=="php" { print $2 }' "$W/app_issues.tsv" | awk '{ r=($0=="High")?3:($0=="Medium")?2:1; if (r>m) { m=r; s=$0 } } END { print s }')
    if grep -q '^Runtimes	PHP	' "$W/app_comp.tsv"; then
        if [ -n "$_c" ]; then _sev=$_cs; _r="$_c"; else _sev=Passed; _r="Production PHP settings"; fi
        finding HA-7015 "$AP" "PHP settings unsafe for production" $_sev "$_r" "expose_php Off, display_errors Off, allow_url_include Off" \
            "Displayed errors leak paths and queries; allow_url_include allows remote code inclusion; the PHP version banner helps attackers." \
            "Use php.ini-production values and reload PHP-FPM / Apache." "ISO 27002:2022 8.9, 8.28; OWASP ASVS 14.3" "php -i | grep -E 'expose_php|display_errors|allow_url_include'."
    fi
}
