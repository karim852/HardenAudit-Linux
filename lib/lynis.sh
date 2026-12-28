# shellcheck shell=sh
# HardenAudit for Linux - Lynis baseline (Lynis is run unmodified, like HardeningKitty on Windows).
# Lynis 3.x, CISOfy, GPLv3 - https://github.com/CISOfy/lynis

lynis_group_title() {
    case "$1" in
        accounting) echo "Accounting" ;; authentication) echo "Users, groups and authentication" ;; banners) echo "Banners and identification" ;;
        boot_services) echo "Boot and services" ;; containers) echo "Containers" ;; crypto) echo "Cryptography" ;; databases) echo "Databases" ;;
        dns) echo "DNS" ;; file_integrity) echo "File integrity" ;; file_permissions) echo "File permissions" ;; filesystems) echo "File systems" ;;
        firewalls) echo "Firewalls" ;; hardening) echo "Hardening" ;; homedirs) echo "Home directories" ;; insecure_services) echo "Insecure services" ;;
        kerberos) echo "Kerberos" ;; kernel) echo "Kernel" ;; kernel_hardening) echo "Kernel hardening" ;; ldap) echo "LDAP" ;; logging) echo "Logging and files" ;;
        mac_frameworks) echo "Security frameworks (MAC)" ;; mail_messaging) echo "Mail and messaging" ;; malware) echo "Malware" ;; memory_processes) echo "Memory and processes" ;;
        nameservices) echo "Name services" ;; networking) echo "Networking" ;; php) echo "PHP" ;; ports_packages) echo "Software: packages" ;;
        printers_spoolers) echo "Printers and spools" ;; scheduling) echo "Scheduled tasks" ;; shells) echo "Shells" ;; snmp) echo "SNMP" ;; squid) echo "Squid" ;;
        ssh) echo "SSH" ;; storage) echo "Storage" ;; storage_nfs) echo "NFS" ;; system_integrity) echo "System integrity" ;; time) echo "Time and synchronization" ;;
        tooling) echo "Security tooling" ;; usb) echo "USB devices" ;; virtualization) echo "Virtualization" ;; webservers) echo "Web servers" ;; *) echo "$1" ;;
    esac
}

# apt_security_source [APT_DIR]: first active apt source with security updates, in .list or .sources
# (deb822) format, mirror+file lists included. Lynis (PKGS-7388) misses the last two.
apt_security_source() {
    _ad=${1:-/etc/apt}
    for _f in "$_ad/sources.list" "$_ad"/sources.list.d/*.list "$_ad"/sources.list.d/*.sources; do
        [ -r "$_f" ] || continue
        _hit=$(awk -v fmt="${_f##*.}" '
            function secure(uris, suites,    n, i, a, p, l, ok) {
                n=split(suites, a, " "); for (i=1; i<=n; i++) if (a[i] ~ /^[a-z]+-security$/ || a[i] ~ /^[a-z]+\/updates\/?$/) return 1
                n=split(uris, a, " ")
                for (i=1; i<=n; i++) {
                    if (a[i] ~ repo) return 1
                    if (a[i] !~ /^mirror\+file:/) continue
                    p=a[i]; sub(/^mirror\+file:(\/\/)?/, "", p); ok=0
                    while ((getline l < p) > 0) if (l !~ /^[ \t]*#/ && l ~ repo) ok=1
                    close(p); if (ok) return 1
                }
                return 0
            }
            function flush() { if (f["types"] ~ /(^| )deb( |$)/ && tolower(f["enabled"]) !~ /no|false|0/ && secure(f["uris"], f["suites"])) hit=1
                               f["types"]=f["uris"]=f["suites"]=f["enabled"]=k="" }
            BEGIN { repo="security\\.debian\\.org|security\\.ubuntu\\.com|/debian-security" }
            /^[ \t]*#/ { next }
            fmt=="list" { if ($1 != "deb") next; sub(/^[ \t]*deb[ \t]+/, ""); sub(/^\[[^]]*\][ \t]*/, ""); if (secure($1, $2)) hit=1; next }
            /^[ \t]*$/ { flush(); next }
            /^[^ \t:]+:/ { k=tolower($0); sub(/:.*/, "", k); sub(/^[^:]*:/, "") }
            { gsub(/[ \t]+/, " "); sub(/^ /, ""); sub(/ $/, ""); f[k]=f[k] (f[k] ? " " : "") $0 }
            END { flush(); if (hit) print "yes" }' "$_f")
        [ "$_hit" = yes ] && { echo "$_f"; return 0; }
    done
    return 0
}

run_lynis() {
    LYNIS_OK=no; LYNIS_VERSION=""; LYNIS_INDEX=""; LYNIS_EXEC=0; LYNIS_SKIP=0
    : > "$W/hk.tsv"; : > "$W/lynis_vuln.tsv"; : > "$W/lynis_exc.tsv"
    if [ "$NO_LYNIS" = 1 ]; then err "Baseline (Lynis)" "Lynis not run (--no-lynis)."; return 0; fi
    _src="$HERE/lynis"
    if [ ! -f "$_src/lynis" ]; then
        if have lynis && [ -d /usr/share/lynis ]; then _src=""; else err "Baseline (Lynis)" "Lynis not found next to the script ($HERE/lynis) nor installed."; return 0; fi
    fi
    # Lynis refuses include files not owned by the user running it: run a private copy owned by the auditor account.
    if [ -n "$_src" ]; then
        cp -R "$_src" "$W/lynis" 2>/dev/null || { err "Baseline (Lynis)" "Cannot copy Lynis to the working folder."; return 0; }
        chmod -R go-w "$W/lynis" 2>/dev/null
        _cmd="./lynis"; _cwd="$W/lynis"
    else _cmd="lynis"; _cwd="$W"; fi
    say "Running Lynis baseline audit (unmodified, a few minutes; stopped after ${LYNIS_TIMEOUT}s)..."
    _t0=$(date +%s)
    ( cd "$_cwd" && T "$LYNIS_TIMEOUT" sh $_cmd audit system --quick --no-colors --no-log --report-file "$W/lynis-report.dat" ) > "$W/lynis-console.txt" 2>&1
    _rc=$?; _el=$(( $(date +%s) - _t0 ))
    # time limit reached: GNU timeout returns 124, BusyBox 143 / 137; the elapsed time covers every variant
    _to=0; case "$_rc" in 124|137|143) _to=1 ;; esac; [ "$_el" -ge "$LYNIS_TIMEOUT" ] && _to=1
    if [ ! -s "$W/lynis-report.dat" ] && [ "$_to" = 1 ]; then err "Baseline (Lynis)" "Lynis stopped by the time limit (${LYNIS_TIMEOUT}s, option --lynis-timeout) before writing its report: Lynis baseline not used."; return 0; fi
    if [ ! -s "$W/lynis-report.dat" ]; then err "Baseline (Lynis)" "Lynis produced no report (exit code $_rc). Last output: $(tail -3 "$W/lynis-console.txt" | tr '\n' ' ' | cut -c1-300)"; return 0; fi
    if [ "$_to" = 1 ]; then
        _ex=$(sed -n 's/^tests_executed=//p' "$W/lynis-report.dat" | tr '|' '\n' | awk 'NF' | wc -l | tr -d ' ')
        _ix=$(sed -n 's/^hardening_index=//p' "$W/lynis-report.dat" | head -1)
        if [ -z "$_ix" ]; then err "Baseline (Lynis)" "Lynis stopped by the time limit (${LYNIS_TIMEOUT}s, option --lynis-timeout) after ${_ex:-0} tests, before computing its hardening index: Lynis baseline not used."; return 0; fi
        err "Baseline (Lynis)" "Lynis stopped after ${LYNIS_TIMEOUT}s: results are partial."
    fi
    LYNIS_OK=yes
    _rep="$W/lynis-report.dat"
    LYNIS_VERSION=$(sed -n 's/^lynis_version=//p' "$_rep" | head -1)
    LYNIS_INDEX=$(sed -n 's/^hardening_index=//p' "$_rep" | head -1)
    # test catalogue: ID, group, weight, description (from the include files of the copy that ran)
    _inc="$W/lynis/include"; [ -d "$_inc" ] || _inc=/usr/share/lynis/include
    for _f in "$_inc"/tests_*; do
        _g=${_f##*/tests_}
        sed -n 's/.*Register --test-no \([A-Z0-9-]*\).*--weight \([LMH]\).*--description "\([^"]*\)".*/\1	\2	\3/p' "$_f" 2>/dev/null |
            awk -F '\t' -v g="$(lynis_group_title "$_g")" '{ print $1 "\t" g "\t" $2 "\t" $3 }'
    done > "$W/lynis_cat.tsv"
    sed -n 's/^tests_executed=//p' "$_rep" | tr '|' '\n' | awk 'NF' > "$W/lynis_exec.txt"
    sed -n 's/^tests_skipped=//p' "$_rep" | tr '|' '\n' | awk 'NF' > "$W/lynis_skip.txt"
    LYNIS_EXEC=$(wc -l < "$W/lynis_exec.txt" | tr -d ' '); LYNIS_SKIP=$(wc -l < "$W/lynis_skip.txt" | tr -d ' ')
    if [ "$LYNIS_EXEC" = 0 ] || [ -z "$LYNIS_INDEX" ]; then
        LYNIS_OK=no; LYNIS_INDEX=""
        err "Baseline (Lynis)" "Lynis stopped before running its tests: $(grep -iE 'fatal|error' "$W/lynis-console.txt" | tail -2 | tr '\n' ' ' | cut -c1-250)"
        return 0
    fi
    sed -n 's/^vulnerable_package\[\]=//p' "$_rep" > "$W/lynis_vuln.tsv"
    sed -n 's/^exception_event\[\]=//p' "$_rep" | awk -F '|' '{ print $1 "\t" $2 }' > "$W/lynis_exc.tsv"
    # one row per executed test: warning -> High, suggestion -> Medium (weight H) / Low, else Passed
    grep -E '^(warning|suggestion)\[\]=' "$_rep" | sed 's/\[\]=/	/' > "$W/lynis_ws.tsv"
    # PKGS-7388 false alarm: the security repository exists in a format Lynis does not read
    _sec=""
    if grep -q '^warning	PKGS-7388|' "$W/lynis_ws.tsv"; then
        _sec=$(apt_security_source)
        if [ -n "$_sec" ]; then grep -v '^warning	PKGS-7388|' "$W/lynis_ws.tsv" > "$W/lynis_ws2.tsv"; mv "$W/lynis_ws2.tsv" "$W/lynis_ws.tsv"; fi
    fi
    awk -F '\t' -v sec="$_sec" '
        FILENAME==ARGV[1] { grp[$1]=$2; wt[$1]=$3; desc[$1]=$4; next }
        FILENAME==ARGV[2] { split($2, p, "|"); id=p[1]; sub(/:.*/,"",id); txt=p[2]; det=(p[3]!="" && p[3]!="-") ? " (" p[3] ")" : ""; sol=(p[4]!="" && p[4]!="-") ? " - " p[4] : ""
                            if ($1=="warning") w[id]=w[id] (w[id]?"; ":"") txt det; else s[id]=s[id] (s[id]?"; ":"") txt det sol; next }
        { id=$1; if (id in done) next; done[id]=1
          g=(id in grp) ? grp[id] : "Other"; d=(id in desc) ? desc[id] : id
          if (id in w) { sev="High"; tr="Failed"; res="Warning: " w[id] (s[id] ? "; suggestion: " s[id] : ""); recm=(s[id] ? s[id] : "Resolve the warning") }
          else if (id in s) { sev=(wt[id]=="H") ? "Medium" : "Low"; tr="Failed"; res="Suggestion raised"; recm=s[id] }
          else { sev=(wt[id]=="H") ? "High" : (wt[id]=="M") ? "Medium" : "Low"; tr="Passed"; res=(id=="PKGS-7388" && sec!="") ? "Security repository found in " sec " (format not read by Lynis)" : "No warning or suggestion"; recm="" }
          print id "\t" g "\t" d "\t" sev "\t" res "\t" recm "\t" tr "\t" (tr=="Passed" ? "Passed" : sev) "\t" (wt[id]=="" ? "-" : wt[id]) }' \
        "$W/lynis_cat.tsv" "$W/lynis_ws.tsv" "$W/lynis_exec.txt" > "$W/hk.tsv"
    # warnings / suggestions of tests not in the executed list (plugins, sub-tests) are kept too
    awk -F '\t' 'FILENAME==ARGV[1] { seen[$1]=1; next } { split($2, p, "|"); id=p[1]; sub(/:.*/,"",id); if (id in seen || id in out) next; out[id]=1
        print id "\tOther\t" id "\t" ($1=="warning" ? "High" : "Low") "\t" ($1=="warning" ? "Warning: " : "Suggestion: ") p[2] "\t" ($1=="suggestion" ? p[2] : "") "\tFailed\t" ($1=="warning" ? "High" : "Low") "\t-" }' "$W/hk.tsv" "$W/lynis_ws.tsv" >> "$W/hk.tsv"
}
