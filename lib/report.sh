# shellcheck shell=sh
# HardenAudit for Linux - JSON / CSV / HTML report.

kv() { rec "$W/kv_$1.tsv" "$2" "$3"; }

build_kv() {
    : > "$W/kv_overview.tsv"; : > "$W/kv_os.tsv"; : > "$W/kv_hardening.tsv"
    kv overview "Host name" "$HOSTNAME_S"; kv overview "FQDN" "$FQDN"; kv overview "DNS domain" "${DNS_DOMAIN:-none}"
    kv overview "Directory join" "${REALM:+$REALM ($REALM_TYPE)}${REALM:-not joined (local accounts only)}"
    kv overview "Role (detected)" "$ROLE"; kv overview "Virtualization" "$VIRT"; kv overview "Container" "${CONTAINER:-no}"
    kv overview "Init system" "$INIT"; kv overview "Package manager" "$PKG (updates: $UPD)"
    kv overview "Uptime" "$(awk '{ d=int($1/86400); h=int(($1%86400)/3600); print d " day(s) " h " hour(s)" }' /proc/uptime 2>/dev/null)"
    kv overview "CPU" "$(awk -F': ' '/^model name/ { m=$2 } /^processor/ { n++ } END { print n " x " m }' /proc/cpuinfo 2>/dev/null)"
    kv overview "Memory" "$(awk '/^MemTotal/ { printf "%.1f GB", $2/1048576 }' /proc/meminfo 2>/dev/null)"
    _ips=""; if have ip; then _ips=$(ip -o addr show scope global 2>/dev/null | awk '{ print $2 " " $4 }' | head -8 | tr '\n' ';' | sed 's/;$//; s/;/; /g'); elif have hostname; then _ips=$(hostname -I 2>/dev/null); fi
    kv overview "IP addresses" "${_ips:-not collected}"
    kv overview "Time zone" "$(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null | sed 's#.*zoneinfo/##')"
    kv overview "Run as" "$(id -un 2>/dev/null) (uid $(id -u))$( [ -n "${SUDO_USER:-}" ] && echo ", via sudo from $SUDO_USER")"
    kv os "Distribution" "$OS_PRETTY"; kv os "ID / version" "$OS_ID $OS_VER${OS_CODENAME:+ ($OS_CODENAME)}"; kv os "Family (ID_LIKE)" "${OS_LIKE:-none}"
    kv os "Kernel" "$KERNEL ($ARCH)"; kv os "Newest installed kernel" "${KERNEL_NEWEST:-n/a}"
    _eol=$(eol_info); kv os "Vendor support until" "${_eol:+${_eol%%;*} (${_eol#*;})}${_eol:-not in the built-in table}"
    case "${OS_EOL_STATUS:-}" in eol) kv os "Support status" "END OF LIFE${OS_EXT:+ - $OS_EXT}" ;; soon) kv os "Support status" "ends in ${OS_EOL_LEFT} days" ;; supported) kv os "Support status" "supported" ;; esac
    [ -n "${KERNEL_BUILD:-}" ] && kv os "Running kernel built on" "$KERNEL_BUILD (${KERNEL_AGE} days ago)"
    _inst=$(stat -c %W / 2>/dev/null); case "$_inst" in ''|0|-) _inst=$(ls -ld --time-style=+%Y-%m-%d /var/log/installer 2>/dev/null | awk '{print $6}') ;; *) _inst=$(date -d "@$_inst" +%Y-%m-%d 2>/dev/null) ;; esac
    kv os "Installed (approx.)" "${_inst:-unknown}"
    kv os "Packages installed" "$(wc -l < "$W/pkgs.tsv" | tr -d ' ')"
    kv os "Kernel command line" "$(printf '%s' "$CMDLINE" | sed 's/\(password\|passwd\|pwd\|key\)=[^ ]*/\1=***/gI' | cut -c1-400)"
    kv hardening "Mandatory access control" "$MAC: $MAC_STATE"; kv hardening "Secure Boot" "$SECBOOT"
    for _k in kernel.randomize_va_space kernel.yama.ptrace_scope kernel.dmesg_restrict kernel.kptr_restrict kernel.unprivileged_bpf_disabled fs.protected_symlinks fs.protected_hardlinks fs.suid_dumpable net.ipv4.ip_forward net.ipv4.tcp_syncookies; do
        kv hardening "$_k" "$(sysctl_get "$_k")"
    done
}

cis_sections_json() {
    awk -F '\t' -v mapf="$MAPF" -v t1="$(cis_section_title 1)" -v t2="$(cis_section_title 2)" -v t3="$(cis_section_title 3)" -v t4="$(cis_section_title 4)" -v t5="$(cis_section_title 5)" -v t6="$(cis_section_title 6)" -v t7="$(cis_section_title 7)" "$AWK_MAP"'
    function esc(s,   o, i, c) { s = u8(s); o = ""; while ((i = match(s, /[\\"<\001-\037]/)) > 0) { c = substr(s, i, 1); o = o substr(s, 1, i - 1); if (c == "\\") o = o "\\\\"; else if (c == "\"") o = o "\\\""; else if (c == "<") o = o "\\u003c"; else o = o " "; s = substr(s, i + 1) } return o s }
    BEGIN { map_load(mapf); title[1]=t1; title[2]=t2; title[3]=t3; title[4]=t4; title[5]=t5; title[6]=t6; title[7]=t7 }
    { s=$1; n[s]++; if ($4=="Passed") p[s]++; else if ($4=="Failed") f[s]++; else na[s]++
      row[s, n[s]] = "{\"Section\":\"" esc($1) "\",\"ID\":\"" esc($2) "\",\"Name\":\"" esc($3) "\",\"Status\":\"" esc($4) "\",\"Severity\":\"" esc($5) "\",\"Result\":\"" esc(map($6)) "\",\"Recommended\":\"" esc($7) "\",\"Note\":\"" esc($8) "\"}" }
    END { printf "["; for (s=1; s<=7; s++) { if (!(s in n)) continue; a=p[s]+f[s]; c=(a>0) ? sprintf("%.1f", p[s]*100/a) : "null"; sub(/\.0$/,"",c)
            printf "%s{\"Id\":\"%s\",\"Title\":\"%s\",\"Passed\":%d,\"Failed\":%d,\"NotApplicable\":%d,\"Compliance\":%s,\"Checks\":[", (o++ ? "," : ""), s, esc(title[s]), p[s], f[s], na[s], c
            for (i=1; i<=n[s]; i++) printf "%s%s", (i>1 ? "," : ""), row[s, i]; printf "]}" } printf "]" }' "$W/cis.tsv"
}

write_json() {
    _out=$1
    CIS_COMPLIANCE=$(awk -F '\t' '$4=="Passed" { p++ } $4=="Failed" { f++ } END { if (p+f) { c=sprintf("%.1f", p*100/(p+f)); sub(/\.0$/,"",c); print c } }' "$W/cis.tsv")
    HK_STATS=$(awk -F '\t' 'BEGIN { pt["Passed"]=4; pt["Low"]=2; pt["Medium"]=1; pt["High"]=0; pt["Critical"]=0 }
        { t++; c[$8]++; if ($8 in pt) { e+=pt[$8]; m+=4 } }
        END { sc=(m>0) ? sprintf("%.2f", e/m*5+1) : ""; print t+0 "\t" c["Passed"]+0 "\t" c["Low"]+0 "\t" c["Medium"]+0 "\t" c["High"]+0 "\t" sc }' "$W/hk.tsv")
    HK_TOTAL=$(echo "$HK_STATS" | cut -f1); HK_PASSED=$(echo "$HK_STATS" | cut -f2); HK_LOW=$(echo "$HK_STATS" | cut -f3); HK_MED=$(echo "$HK_STATS" | cut -f4); HK_HIGH=$(echo "$HK_STATS" | cut -f5); HK_SCORE=""
    # Baseline score = Lynis hardening index (Lynis method, unchanged) placed on the 1-6 scale of the report
    [ -n "$LYNIS_INDEX" ] && HK_SCORE=$(awk -v i="$LYNIS_INDEX" 'BEGIN { printf "%.2f", 1 + 5 * i / 100 }')
    awk -F '\t' '$4 ~ /regular|directory/ && $1 ~ /[2367]$/ { print $5 "\t" $4 "\t" $1 "\t" $2 "\t" $3 }' "$W/fsscan.tsv" 2>/dev/null | head -2000 > "$W/ww.tsv"
    {
    printf '{"meta":{'
    printf '"hostname":%s,"fqdn":%s,"domain":%s,"domainRole":%s,"role":%s,' "$(jstr "$HOSTNAME_S")" "$(jstr "$FQDN")" "$(jstr "$DOMAIN_TXT")" "$(jstr "$ROLE_TEXT")" "$(jraw "$ROLE")"
    printf '"os":%s,"build":%s,"kernel":%s,"arch":%s,"isAdmin":%s,"generated":%s,"toolVersion":%s,"staleDays":%s,' "$(jraw "$OS_PRETTY")" "$(jraw "$KERNEL")" "$(jraw "$KERNEL")" "$(jraw "$ARCH")" "$(jbool "$IS_ROOT")" "$(jraw "$GENERATED")" "$(jraw "$VERSION")" "$(jnum "$STALE_DAYS")"
    printf '"pseudonymized":%s,"demo":false,"platform":"linux","eventWindowDays":%s,"eventSampleMax":%s,"virtualization":%s,"container":%s,"initSystem":%s,"packageManager":%s,"quick":%s,' \
        "$(jbool "$PSEUDO")" "$(jnum "$EVENT_DAYS")" "$(jnum "$EVENT_MAX")" "$(jraw "$VIRT")" "$(jraw "$CONTAINER")" "$(jraw "$INIT")" "$(jraw "$PKG")" "$(jbool "$QUICK")"
    printf '"osEol":{"status":%s,"date":%s,"label":%s,"daysLeft":%s,"extended":%s},"eolSoftware":' "$(jraw "${OS_EOL_STATUS:-unknown}")" "$(jraw "${OS_EOL_DATE:-}")" "$(jraw "${OS_EOL_LABEL:-}")" "$(jnum "${OS_EOL_LEFT:-}")" "$(jraw "${OS_EXT:-}")"
    awk -F '\t' '$5=="End of life"' "$W/sweol.tsv" > "$W/sweol.cut"; tsvjson "$W/sweol.cut" "Component:e,Version:e,Branch:e,EndOfLife:e,Status:e,Source:s"; printf '},' 
    printf '"findings":'; tsvjson "$W/findings.tsv" "ID:e,Category:e,Name:e,Severity:e,TestResult:e,Result:s,Recommended:e,Risk:e,Recommendation:e,Reference:e,Evidence:e,Details:e"
    printf ',"hk":{"available":%s,"tool":"Lynis","list":%s,"source":"lynis-report.dat","score":%s,"scoreSource":%s,' \
        "$(jbool "$LYNIS_OK")" "$(jraw "Lynis ${LYNIS_VERSION:-?} - audit system --quick (unmodified)")" "$(jnum "$HK_SCORE")" \
        "$(jraw "Lynis hardening index ${LYNIS_INDEX:-n/a} / 100 (Lynis method, unchanged), shown on the 1-6 scale: 1 + 5 x index / 100")"
    printf '"hardeningIndex":%s,"lynisVersion":%s,"executed":%s,"skipped":%s,' "$(jnum "$LYNIS_INDEX")" "$(jraw "$LYNIS_VERSION")" "$(jnum "$LYNIS_EXEC")" "$(jnum "$LYNIS_SKIP")"
    printf '"stats":{"Total":%s,"Passed":%s,"Low":%s,"Medium":%s,"High":%s},"rows":' "$(jnum "$HK_TOTAL")" "$(jnum "$HK_PASSED")" "$(jnum "$HK_LOW")" "$(jnum "$HK_MED")" "$(jnum "$HK_HIGH")"
    tsvjson "$W/hk.tsv" "ID:e,Category:e,Name:e,Severity:e,Result:s,Recommended:s,TestResult:e,SeverityFinding:e,Weight:e"
    printf ',"vulnerablePackages":'; tsvjson "$W/lynis_vuln.tsv" "Package:s"
    printf ',"exceptions":'; tsvjson "$W/lynis_exc.tsv" "Test:e,Message:s"
    printf '},"inventory":{'
    printf '"system":{"overview":'; tsvjson "$W/kv_overview.tsv" "Item:e,Value:s"; printf ',"os":'; tsvjson "$W/kv_os.tsv" "Item:e,Value:s"; printf ',"hardening":'; tsvjson "$W/kv_hardening.tsv" "Item:e,Value:s"; printf '},'
    printf '"accounts":'; tsvjson "$W/accounts.tsv" "Name:s,UID:n,GID:n,Shell:s,Home:s,Interactive:b,PasswordStatus:e,Locked:b,IsAdmin:b,LastLogin:s,DaysSinceLogin:n,PasswordLastChange:s,PasswordAgeDays:n,MaxDays:n,Groups:l,AuthorizedKeys:n,System:b"
    printf ',"lastLogonSource":%s,"admins":' "$(jraw "$LASTLOG_SRC")"; tsvjson "$W/admins.tsv" "Name:s,UID:n,Via:s,Interactive:b"
    printf ',"sudoers":'; tsvjson "$W/sudoers.tsv" "File:s,Principal:s,Rule:s,NoPassword:b,AllCommands:b"
    printf ',"sshKeys":'; tsvjson "$W/sshkeys.tsv" "User:s,File:s,Keys:n,Mode:s,Owner:s,Issue:s"
    printf ',"ssh":{"present":%s,"source":%s,"settings":' "$(jbool "$SSH_PRESENT")" "$(jraw "$SSH_SRC")"; tsvjson "$W/sshd.tsv" "Key:e,Value:s"; printf '},'
    printf '"ports":'; tsvjson "$W/ports.tsv" "Protocol:e,LocalAddress:s,LocalPort:n,Exposure:e,PID:n,ProcessName:s,ProcessPath:s,User:s,Service:s,Firewall:s,Reachable:b,CommandLine:s"
    printf ',"firewall":{"product":%s,"active":%s,"defaultInbound":%s,"evaluated":%s,"products":' "$(jraw "${FW_PRODUCT:-none}")" "$(jbool "$FW_ACTIVE")" "$(jraw "$FW_DEFAULT_IN")" "$(jbool "$FW_EVAL")"
    tsvjson "$W/fwprod.tsv" "Product:e,State:e,DefaultInbound:e"; printf ',"rules":'; head -300 "$W/fwrules.tsv" > "$W/fwrules.cut"; tsvjson "$W/fwrules.cut" "Product:e,Rule:s"; printf '},'
    printf '"software":'; tsvjson "$W/pkgs.tsv" "Name:e,Version:e,Architecture:e,InstallDate:e,Source:e"
    printf ',"updates":{"manager":%s,"checked":%s,"pending":%s,"security":%s,"securityKnown":%s,"indexAgeDays":%s,"lastUpdate":%s,"lastUpdateDays":%s,' \
        "$(jraw "$UPD")" "$(jbool "$UPD_CHECK")" "$(jnum "$UPD_PENDING")" "$(jnum "$UPD_SECURITY")" "$(jbool "$UPD_SEC_KNOWN")" "$(jnum "$UPD_INDEX_AGE")" "$(jraw "$UPD_LAST")" "$(jnum "$UPD_LAST_DAYS")"
    printf '"rebootRequired":%s,"rebootReason":%s,"auto":%s,"autoOk":%s,"runningKernel":%s,"newestKernel":%s,"pendingList":' \
        "$(jbool "$REBOOT_REQ")" "$(jraw "$REBOOT_WHY")" "$(jraw "$AUTO_UPD")" "$(jbool "$AUTO_UPD_OK")" "$(jraw "$KERNEL")" "$(jraw "$KERNEL_NEWEST")"
    tsvjson "$W/pending.tsv" "Package:e,Current:e,Available:e,Security:b,Repository:s"; printf ',"history":'; head -120 "$W/updhist.tsv" > "$W/updhist.cut"; tsvjson "$W/updhist.cut" "Date:e,Action:e,Packages:n"; printf '},'
    printf '"time":{"service":%s,"synchronized":%s,"servers":%s,"details":' "$(jraw "$TIME_SVC")" "$(jraw "$TIME_SYNC")" "$(jstr "$TIME_SERVERS")"; tsvjson "$W/time.tsv" "Item:e,Value:s"; printf '},'
    printf '"shares":{"mapToGuest":%s,"samba":' "$(jraw "${SMB_GLOBAL_GUEST:-}")"; tsvjson "$W/smb.tsv" "Share:s,Path:s,Writable:b,Guest:b,ValidUsers:s,Browseable:b,Special:b"
    printf ',"nfs":'; tsvjson "$W/nfs.tsv" "Path:s,Clients:s,Options:s,Risk:s,File:s"; printf '},'
    printf '"perms":{"scanned":%s,"sensitive":' "$(jbool "$FS_SCANNED")"; tsvjson "$W/sensitive.tsv" "Path:s,Mode:e,Owner:s,Group:s,Expected:e,Status:s,Dangerous:b,Severity:e"
    printf ',"writableExec":'; tsvjson "$W/wexec.tsv" "Path:s,Context:s,Mode:s,Owner:s,Group:s,Issue:s"
    printf ',"worldWritable":'; tsvjson "$W/ww.tsv" "Path:s,Type:e,Mode:e,Owner:s,Group:s"
    printf ',"suid":'; tsvjson "$W/suid.tsv" "Path:s,Mode:e,Owner:s,Group:s,Package:e,Known:b"
    printf ',"unowned":'; tsvjson "$W/unowned.tsv" "Path:s"
    printf ',"homes":'; tsvjson "$W/homes.tsv" "User:s,Home:s,Mode:s,Owner:s,Status:s,DotFiles:s"; printf '},'
    printf '"logging":{"journald":{"storage":%s,"persistent":%s,"maxUse":%s,"forwardToSyslog":%s},"syslog":%s,' "$(jraw "$JD_STORAGE")" "$(jraw "$JD_PERSIST")" "$(jraw "$JD_MAXUSE")" "$(jraw "$JD_FWD_SYSLOG")" "$(jraw "$SYSLOG_D")"
    printf '"auditd":{"installed":%s,"active":%s,"immutable":%s,"rules":%s,"source":%s,"backlog":%s,"maxLogFileAction":%s},' "$(jbool "$AUDIT_INST")" "$(jbool "$AUDIT_ACTIVE")" "$(jbool "$AUDIT_IMMUTABLE")" "$(jnum "$AUDIT_RULES")" "$(jraw "$AUDIT_RULES_SRC")" "$(jraw "$AUDIT_BACKLOG")" "$(jraw "$AUDIT_MAXACT")"
    printf '"auditAreas":'; tsvjson "$W/auditareas.tsv" "Area:e,UseCase:e,Covered:b,Rule:s,Keys:s"
    printf ',"auditKeys":'; tsvjson "$W/auditkeys.tsv" "Key:s,Count:n"
    printf ',"forwarders":'; tsvjson "$W/fwd.tsv" "Agent:e,AgentRunning:b,ConfigFile:s,Destination:s,Status:e"
    printf ',"secrets":'; tsvjson "$W/secrets.tsv" "File:s,Key:s"
    printf ',"agents":'; tsvjson "$W/agents.tsv" "Product:e,Role:e,Status:e,Path:s"
    printf ',"logFiles":'; tsvjson "$W/logfiles.tsv" "File:s,SizeKB:n,LastModified:s,AgeHours:n,Mode:s,Owner:s"
    printf ',"coverage":'; tsvjson "$W/coverage.tsv" "Status:e,Area:e,Event:e,UseCase:e,Count:n,LastSeen:e,Source:e,Forwarded:e,KeyEvent:b"
    printf ',"coverageSource":%s,"eventsRead":%s},' "$(jraw "$COV_SRC")" "$(jnum "$EVENTS_READ")"
    printf '"processes":{"total":%s,"kernelThreads":%s,"byUser":' "$(jnum "$PROC_TOTAL")" "$(jnum "$PROC_KTHREADS")"
    tsvjson "$W/proc_byuser.tsv" "User:s,Count:n,MemoryMB:n"
    printf ',"list":'; tsvjson "$W/proc_view.tsv" "PID:n,User:s,UID:n,Name:s,Executable:s,Package:e,Deleted:b,PPID:n,MemoryKB:n,Started:e,Unit:s,Container:b,State:e,CommandLine:s,Flags:e"; printf '},'
    printf '"directory":{"joined":%s,"type":%s,"domain":%s,"client":%s,"servers":%s,"access":%s,"summary":' "$(jbool "$DIR_JOINED")" "$(jraw "$DIR_TYPE")" "$(jstr "$DIR_DOMAIN")" "$(jraw "$DIR_CLIENT")" "$(jstr "$DIR_SERVERS")" "$(jstr "$DIR_ACCESS")"
    tsvjson "$W/dir_kv.tsv" "Item:e,Value:s"; printf ',"sssd":'; tsvjson "$W/dir_sssd.tsv" "Section:s,Key:e,Value:s"
    printf ',"realm":'; tsvjson "$W/dir_realm.tsv" "Realm:s,Key:e,Value:s"; printf ',"sudo":'; tsvjson "$W/dir_sudo.tsv" "Principal:s,Rule:s,NoPassword:b,AllCommands:b,File:s"
    printf ',"users":'; tsvjson "$W/dir_users.tsv" "User:s,Seen:e,Home:s,Date:e"; printf ',"keytab":'; tsvjson "$W/dir_keytab.tsv" "Principal:s,Kvno:s,Timestamp:s"
    printf ',"issues":'; tsvjson "$W/dir_issues.tsv" "Kind:e,Issue:s"; printf '},'
    printf '"passwordPolicy":{"chage":%s,"module":%s,"lockout":%s,"weak":%s,"settings":' "$(jbool "$PW_CHAGE")" "$(jraw "$PW_MOD")" "$(jraw "$PW_LOCK")" "$(jnum "$PW_WEAK")"
    tsvjson "$W/pwpol.tsv" "Source:e,Setting:e,Value:e,Recommended:e,Status:e"
    printf ',"accounts":'; tsvjson "$W/pwacct.tsv" "Account:s,Hash:e,LastChange:e,MinDays:e,MaxDays:e,WarnDays:e,PasswordExpires:e,PasswordInactive:e,AccountExpires:e,Status:e,Source:e"
    sed -e 's/[[:space:]]\{1,\}/ /g' "$W/pam_lines.txt" 2>/dev/null | awk 'NF' > "$W/pam_lines.cut"; printf ',"pam":'; tsvjson "$W/pam_lines.cut" "Line:s"; printf '},'
    printf '"apps":{"components":'; tsvjson "$W/app_comp.tsv" "Category:e,Name:e,Version:e,State:s,Detail:s"
    printf ',"containers":'; tsvjson "$W/app_ctr.tsv" "Engine:e,Name:s,Image:s,Status:e,User:s,Ports:s,Mounts:s,Capabilities:e,Network:s,Risk:e,Created:e"
    printf ',"kubelet":'; tsvjson "$W/app_k8s.tsv" "Config:s,AnonymousAuth:e,ReadOnlyPort:e,AuthorizationMode:e"
    printf ',"web":'; tsvjson "$W/app_web.tsv" "Server:e,Version:e,State:e,Ports:e,Disclosure:e,TlsProtocols:e,DirectoryListing:e,Sites:s"
    printf ',"databases":'; tsvjson "$W/app_db.tsv" "Name:e,Version:e,State:e,Ports:e,Exposure:s,Authentication:s"
    printf ',"certificates":'; tsvjson "$W/app_certs.tsv" "Service:e,File:s,Subject:s,Issuer:s,NotAfter:e,Key:e,Signature:e,Status:e"
    printf ',"issues":'; tsvjson "$W/app_issues.tsv" "Kind:e,Severity:e,Issue:s"
    printf ',"eol":'; tsvjson "$W/sweol.tsv" "Component:e,Version:e,Branch:e,EndOfLife:e,Status:e,Source:s"
    printf ',"kernelBuild":%s,"kernelAgeDays":%s},' "$(jraw "${KERNEL_BUILD:-}")" "$(jnum "${KERNEL_AGE:-}")"
    printf '"cis":{"listUsed":"HardenAudit Linux CIS-style checks","isCisList":true,"role":%s,"compliance":%s,"sections":' "$(jraw "$ROLE")" "$(jnum "$CIS_COMPLIANCE")"
    cis_sections_json
    printf ',"detected":{'
    _first=1
    for _d in sysctl modules mounts perms ssh policy auditrules; do
        [ "$_first" = 1 ] || printf ','; _first=0
        printf '"%s":' "$_d"; tsvjson "$W/cisdet_$_d.tsv" "Section:e,Key:e,Value:s,Expected:e,Cis:e"
    done
    printf '}}},"errors":'; tsvjson "$W/errors.tsv" "Collector:e,Message:s"
    if [ -n "$CANARY_TOKEN" ]; then printf ',"canary":{"token":%s,"time":%s}}' "$(jraw "$CANARY_TOKEN")" "$(jraw "$CANARY_TIME")"; else printf ',"canary":null}'; fi
    } > "$_out"
}

write_csv() {  # findings CSV (same columns as the Windows version), UTF-8 with BOM for Excel
    { printf '\357\273\277'
      printf '"ID","Category","Name","Severity","TestResult","Result","Recommended","Risk","Recommendation","Reference","Evidence"\r\n'
      awk -F '\t' -v mapf="$MAPF" "$AWK_MAP"'BEGIN { map_load(mapf) } { o=""; for (i=1;i<=11;i++) { v=u8((i==6) ? map($i) : $i); if (v ~ /^[=+@\t\r-]/) v="\047" v; gsub(/"/,"\"\"",v); o=o (i>1?",":"") "\"" v "\"" } printf "%s\r\n", o }' "$W/findings.tsv"
    } > "$1"
}

font_face() {
    _ff="$HERE/assets/fonts"
    _b64() { if have base64; then base64 < "$1" | tr -d '\n'; elif have openssl; then openssl base64 -A < "$1"; fi; }
    _e=$(_b64 "$_ff/dm-sans-latin-ext-wght-normal.woff2" 2>/dev/null); _l=$(_b64 "$_ff/dm-sans-latin-wght-normal.woff2" 2>/dev/null)
    [ -n "$_e" ] && printf "@font-face { font-family: 'DM Sans'; font-style: normal; font-display: swap; font-weight: 100 1000; src: url(data:font/woff2;base64,%s) format('woff2'); unicode-range: U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF; }\n" "$_e"
    [ -n "$_l" ] && printf "@font-face { font-family: 'DM Sans'; font-style: normal; font-display: swap; font-weight: 100 1000; src: url(data:font/woff2;base64,%s) format('woff2'); unicode-range: U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD; }\n" "$_l"
}

write_html() {  # write_html data.json out.html
    font_face > "$W/fontface.css"
    awk -v data="$1" -v font="$W/fontface.css" '
        function cat(f,   l) { while ((getline l < f) > 0) printf "%s\n", l; close(f) }
        function catraw(f,   l, n) { n=0; while ((getline l < f) > 0) { printf "%s%s", (n++ ? "\n" : ""), l } close(f) }
        index($0, "/*__FONT_FACE__*/") { i=index($0, "/*__FONT_FACE__*/"); printf "%s", substr($0, 1, i-1); cat(font); print substr($0, i+17); next }
        index($0, "/*__REPORT_DATA__*/") { i=index($0, "/*__REPORT_DATA__*/"); printf "%s", substr($0, 1, i-1); catraw(data); print substr($0, i+19); next }
        { print }' "$HERE/assets/report-template-linux.html" > "$2"
}

# ---------------------------------------------------------------- pseudonymisation
# Writes $W/map.tsv; the replacement itself is done on the values by js, tsvjson, the CIS view and the CSV
# writer (see AWK_MAP in common.sh) once MAPF points to that file.
build_mapping() {
    : > "$W/map.tsv"
    _n=0
    rec "$W/map.tsv" "$HOSTNAME_S" "HOST-01"
    [ -n "$DNS_DOMAIN" ] && rec "$W/map.tsv" "$DNS_DOMAIN" "domain.example"
    [ -n "$REALM" ] && [ "$REALM" != "$DNS_DOMAIN" ] && rec "$W/map.tsv" "$REALM" "REALM.EXAMPLE"
    # directory domain in every spelling (lower / upper case, NetBIOS name) and directory servers
    for _d in "${DIR_DOMAIN:-}" "${REALM:-}"; do
        [ -n "$_d" ] || continue
        _lo=$(printf '%s' "$_d" | tr 'A-Z' 'a-z'); _up=$(printf '%s' "$_d" | tr 'a-z' 'A-Z')
        awk -F '\t' -v d="$_lo" '$1==d { f=1 } END { exit !f }' "$W/map.tsv" || rec "$W/map.tsv" "$_lo" "domain.example"
        awk -F '\t' -v d="$_up" '$1==d { f=1 } END { exit !f }' "$W/map.tsv" || rec "$W/map.tsv" "$_up" "DOMAIN.EXAMPLE"
        # the same domain as an LDAP name (search bases, bind accounts)
        case "$_lo" in *.*) _dn="dc=$(printf '%s' "$_lo" | sed 's/\./,dc=/g')"; rec "$W/map.tsv" "$_dn" "dc=domain,dc=example"; rec "$W/map.tsv" "$(printf '%s' "$_dn" | sed 's/dc=/DC=/g')" "DC=domain,DC=example" ;; esac
        _nb=$(printf '%s' "$_up" | cut -d. -f1); [ ${#_nb} -ge 3 ] && rec "$W/map.tsv" "$_nb" "DOMAIN"
    done
    for _sv in ${DIR_SERVERS:-}; do _h=$(printf '%s' "$_sv" | sed -E 's#^[a-z]+://##; s#[:/].*##'); [ -n "$_h" ] && [ "$_h" != _srv_ ] && rec "$W/map.tsv" "$_h" "dc.domain.example"; done
    # human accounts (UID_MIN and above, a second UID 0 account, and accounts below UID_MIN whose home is
    # under /home: people created with a system UID), directory accounts seen on the host, accounts named in sudoers / admin lists
    { awk -F: -v min="${UID_MIN:-1000}" '$1 != "root" && $1 != "nobody" && ($3>=min || $3==0 || $6 ~ /^\/home\//) { print $1 }' /etc/passwd
      awk -F '\t' '{ u=$1; sub(/^.*\\/,"",u); sub(/@.*/,"",u); print u }' "$W/dir_users.tsv" 2>/dev/null
      awk -F '\t' 'NR==FNR { split($0,a,":"); l[a[1]]=1; next } !($2 in l) && $2 !~ /^[0-9]+$/ { u=$2; sub(/^.*\\/,"",u); sub(/@.*/,"",u); print u }' /etc/passwd "$W/proc_users.tsv" 2>/dev/null
      awk -F '\t' '{ n=split($2, a, ","); for (i=1;i<=n;i++) { p=a[i]; gsub(/"/,"",p); if (p !~ /^(root|ALL)$/ && p !~ /^[%!#+]/) print p } }' "$W/sudoers.tsv" 2>/dev/null
      [ -n "${SUDO_USER:-}" ] && echo "$SUDO_USER"; } | awk 'NF && !s[$0]++' | while read -r _u; do
        _n=$((_n+1)); rec "$W/map.tsv" "$_u" "$(printf 'USER-%02d' "$_n")"
    done
}
