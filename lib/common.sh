# shellcheck shell=sh
# HardenAudit for Linux - shared helpers (POSIX sh + awk, no bash required).
# All collectors write tab-separated records into the working folder $W; the report step
# converts them to JSON. Values are sanitised (tabs / new lines -> spaces) when written.

TAB=$(printf '\t')

# HA_DEBUG=1: awk errors are written to the working folder even where the call silences stderr
if [ "${HA_DEBUG:-0}" = 1 ]; then awk() { command awk "$@" 2>>"${W:-/tmp}/awk-errors.txt"; }; fi

have() { command -v "$1" >/dev/null 2>&1; }

# rec FILE field1 field2 ...  -> one TSV record (tabs/CR/LF inside fields become spaces)
rec() {
    _rf=$1; shift
    { printf '%s\037' "$@" | tr '\t\r\n\037' '   \t'; echo; } >> "$_rf"
}

# err COLLECTOR MESSAGE -> collection error shown in "Method & limits"
err() { rec "$W/errors.tsv" "$1" "$2"; }

# log line on the console (animated console: becomes the sub-label of the running step)
say() {
    if [ "${UI:-0}" = 1 ]; then
        if [ "${UI_ACTIVE:-0}" = 1 ]; then printf '%s' "$*" > "$W/ui_sub"; else printf '     %s%s %s%s\n' "$C_D" "$G_DOT" "$*" "$C_R"; fi
        return 0
    fi
    printf '[*] %s - %s\n' "$(date '+%H:%M:%S')" "$*"
}

# T SECONDS cmd args...  -> run with a timeout when the system has one
T() {
    _ts=$1; shift
    case "$TIMEOUT_STYLE" in
        gnu)  timeout "$_ts" "$@" ;;
        bb)   timeout -t "$_ts" "$@" ;;
        *)    "$@" ;;
    esac
}
TIMEOUT_STYLE=none
if have timeout; then
    if timeout 2 true >/dev/null 2>&1; then TIMEOUT_STYLE=gnu
    elif timeout -t 2 true >/dev/null 2>&1; then TIMEOUT_STYLE=bb; fi
fi

# Days between today and an epoch / a date string (GNU and BusyBox date both accept YYYY-MM-DD)
NOW_EPOCH=$(date +%s)
epoch_of() { date -d "$1" +%s 2>/dev/null; }
days_since_epoch() { [ -n "$1" ] && echo $(( (NOW_EPOCH - $1) / 86400 )); }

# file metadata: "mode owner group" (mode in octal, e.g. 644)
# -L: symbolic links are followed (/bin -> usr/bin is judged on its target)
fstat() { stat -L -c '%a %U %G' "$1" 2>/dev/null; }
fmode() { stat -L -c '%a' "$1" 2>/dev/null; }
fowner() { stat -L -c '%U' "$1" 2>/dev/null; }
fgroup() { stat -L -c '%G' "$1" 2>/dev/null; }

# mode_within MODE MAX -> true when MODE grants nothing beyond MAX (e.g. mode_within 640 644)
mode_within() { [ -n "$1" ] && [ $(( 0$1 & ~0$2 & 07777 )) -eq 0 ]; }
# other/group write bits
mode_o_w() { [ -n "$1" ] && [ $(( 0$1 & 02 )) -ne 0 ]; }
mode_g_w() { [ -n "$1" ] && [ $(( 0$1 & 020 )) -ne 0 ]; }
mode_o_r() { [ -n "$1" ] && [ $(( 0$1 & 04 )) -ne 0 ]; }

# Kernel parameter from /proc/sys (no sysctl binary needed). Empty when absent.
sysctl_get() {
    _sp=$(printf '%s' "$1" | tr '.' '/')
    [ -r "/proc/sys/$_sp" ] && tr -s ' \t' ' ' < "/proc/sys/$_sp" | head -1
}

# Process table built once: pid comm exe uid unit cmdline
proc_running() {  # proc_running REGEX  (matched against comm and exe basename, whole word)
    [ -s "$W/procs.tsv" ] || return 1
    awk -F '\t' -v re="^($1)$" '{ n=$3; sub(/.*\//,"",n); if ($2 ~ re || n ~ re) { f=1; exit } } END { exit !f }' "$W/procs.tsv"
}

# Service state (systemd, OpenRC, or process fallback)
svc_active() {  # svc_active unit-or-process-name...
    for _s in "$@"; do
        if [ "$INIT" = systemd ]; then
            systemctl is-active --quiet "$_s" 2>/dev/null && return 0
        elif [ "$INIT" = openrc ]; then
            rc-service "$_s" status >/dev/null 2>&1 && return 0
        fi
        proc_running "$_s" && return 0
    done
    return 1
}
svc_enabled() {
    for _s in "$@"; do
        if [ "$INIT" = systemd ]; then
            case "$(systemctl is-enabled "$_s" 2>/dev/null)" in enabled|enabled-runtime|static|alias|indirect) return 0 ;; esac
        elif [ "$INIT" = openrc ]; then
            rc-update show 2>/dev/null | awk -v s="$_s" '$1==s{f=1} END{exit !f}' && return 0
        fi
    done
    return 1
}

# Installed package test against the inventory built by the software collector
pkg_installed() {
    [ -s "$W/pkgs.tsv" ] || return 1
    awk -F '\t' -v re="^($1)$" '$1 ~ re { f=1; exit } END { exit !f }' "$W/pkgs.tsv"
}
pkg_version() {
    awk -F '\t' -v n="$1" '$1==n { print $2; exit }' "$W/pkgs.tsv" 2>/dev/null
}

# Concatenate config files, comments and blank lines removed
cfg_cat() { for _c in "$@"; do [ -r "$_c" ] && cat "$_c"; done 2>/dev/null | sed -e 's/^[[:space:]]*//' -e '/^#/d' -e '/^$/d'; }

# Value of "Key value" / "Key=value" from config files (first match, case-insensitive key)
cfg_val() {  # cfg_val KEY file...
    _k=$1; shift
    cfg_cat "$@" | awk -v k="$_k" 'BEGIN{k=tolower(k)} { line=$0; sub(/[[:space:]]*#.*/,"",line); n=split(line,a,/[[:space:]=]+/); if (tolower(a[1])==k) { sub(/^[^[:space:]=]+[[:space:]]*=?[[:space:]]*/,"",line); gsub(/^"|"$/,"",line); print line; exit } }'
}

# Like cfg_val, but the last value wins: systemd files, where a drop-in overrides the main file.
cfg_last() {  # cfg_last KEY main-file drop-in...
    _k=$1; shift
    cfg_cat "$@" | awk -v k="$_k" 'BEGIN{k=tolower(k)} { line=$0; n=split(line,a,/[[:space:]=]+/); if (tolower(a[1])==k) { sub(/^[^=]*=[[:space:]]*/,"",line); gsub(/^"|"$/,"",line); v=line } } END { if (v != "") print v }'
}

# ---------------- JSON ----------------
# Pseudonymisation (-p): names are replaced in collected VALUES while the JSON / CSV is written, never in
# key names or in the fixed vocabulary of the report (type "e" below, jraw). $W/map.tsv = name<TAB>pseudonym;
# MAPF is empty without -p. A replaced name becomes a marker (digits 0-4 written as \003-\007 between \001
# and \002) until every name was looked up, so a pseudonym is never replaced in turn.
MAPF=""
AWK_MAP='
    function map_load(f,   l, a, i, j, t, k, c) {
        mapn = 0; if (f == "") return
        while ((getline l < f) > 0) { split(l, a, "\t"); if (length(a[1]) < 2) continue; mapn++; mapo[mapn] = a[1]; mapp[mapn] = a[2] }
        close(f)
        for (i = 1; i <= mapn; i++) for (j = i + 1; j <= mapn; j++) if (length(mapo[j]) > length(mapo[i])) { t = mapo[i]; mapo[i] = mapo[j]; mapo[j] = t; t = mapp[i]; mapp[i] = mapp[j]; mapp[j] = t }
        for (i = 1; i <= mapn; i++) { t = ""; k = i; do { c = k % 5; t = sprintf("%c", 3 + c) t; k = int(k / 5) } while (k > 0); mapm[i] = "\001" t "\002"; mapi[mapm[i]] = i } }
    # bytes that are not valid UTF-8 (odd file names) become U+FFFD: the JSON stays readable by every parser
    function u8(s,   o) {
        if (s !~ /[\200-\377]/) return s
        o = ""
        while (match(s, /[\200-\377]/)) {
            o = o substr(s, 1, RSTART - 1); s = substr(s, RSTART)
            if (match(s, /^([\302-\337][\200-\277]|\340[\240-\277][\200-\277]|[\341-\354\356\357][\200-\277][\200-\277]|\355[\200-\237][\200-\277]|\360[\220-\277][\200-\277][\200-\277]|[\361-\363][\200-\277][\200-\277][\200-\277]|\364[\200-\217][\200-\277][\200-\277])/)) { o = o substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1) }
            else { o = o "\357\277\275"; s = substr(s, 2) } }
        return o s }
    function map_bnd(c) { return c == "" || c !~ /[A-Za-z0-9_-]/ }
    function map(s,   i, k, o, r, L, b, a, m) {
        if (!mapn || s == "") return s
        gsub(/[\001-\007]/, " ", s); m = 0
        for (i = 1; i <= mapn; i++) {
            if (!index(s, mapo[i])) continue
            o = ""; r = s; L = length(mapo[i])
            while ((k = index(r, mapo[i])) > 0) {
                b = (k > 1) ? substr(r, k - 1, 1) : substr(o, length(o), 1); a = substr(r, k + L, 1)
                if (map_bnd(b) && map_bnd(a)) { o = o substr(r, 1, k - 1) mapm[i]; m = 1 } else o = o substr(r, 1, k - 1 + L)
                r = substr(r, k + L) }
            s = o r }
        if (!m) return s
        o = ""
        while (match(s, /\001[\003-\007]+\002/)) { o = o substr(s, 1, RSTART - 1) mapp[mapi[substr(s, RSTART, RLENGTH)]]; s = substr(s, RSTART + RLENGTH) }
        return o s }
'
# js STRING -> JSON-escaped string without quotes ("<" escaped so it is safe inside <script>)
js() {
    printf '%s' "$1" | awk -v mapf="$MAPF" "$AWK_MAP"'function esc(s,   o, i, c) { s = u8(s); o = ""; while ((i = match(s, /[\\"<\001-\037]/)) > 0) { c = substr(s, i, 1); o = o substr(s, 1, i - 1); if (c == "\\") o = o "\\\\"; else if (c == "\"") o = o "\\\""; else if (c == "<") o = o "\\u003c"; else o = o " "; s = substr(s, i + 1) } return o s } BEGIN { ORS=""; map_load(mapf) } { if (NR>1) printf " "; printf "%s", esc(map($0)) }'
}
jstr() { printf '"%s"' "$(js "$1")"; }
jraw() { printf '"%s"' "$(MAPF=""; js "$1")"; }   # fixed vocabulary: never pseudonymised
jnum() { case "$1" in ''|*[!0-9.-]*|*.*.*|-) printf null ;; *) printf '%s' "$1" | awk '{ if ($0 ~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?$/) printf "%s", $0; else printf "%d", $0+0 }' ;; esac; }
jbool() { case "$1" in 1|true|True|yes|Yes|Y|on) printf true ;; 0|false|False|no|No|N|off) printf false ;; *) printf null ;; esac; }

# tsvjson FILE "Name:s,Count:n,Enabled:b,Items:l" -> JSON array of objects
#   s = string (pseudonymised with -p), e = fixed vocabulary or audit text (never pseudonymised),
#   n = number (else null), b = boolean (else null), l = list split on "|" (pseudonymised with -p)
tsvjson() {
    if [ ! -s "$1" ]; then printf '[]'; return; fi
    awk -F '\t' -v spec="$2" -v mapf="$MAPF" "$AWK_MAP"'
    function esc(s,   o, i, c) { s = u8(s); o = ""; while ((i = match(s, /[\\"<\001-\037]/)) > 0) { c = substr(s, i, 1); o = o substr(s, 1, i - 1); if (c == "\\") o = o "\\\\"; else if (c == "\"") o = o "\\\""; else if (c == "<") o = o "\\u003c"; else o = o " "; s = substr(s, i + 1) } return o s }
    function val(t, v,   n, a, i, o) {
        if (t == "n") return (v ~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?$/) ? v : "null"
        if (t == "b") { if (v ~ /^(1|true|True|yes|Yes|Y|on)$/) return "true"; if (v ~ /^(0|false|False|no|No|N|off)$/) return "false"; return "null" }
        if (t == "l") { if (v == "") return "[]"; n = split(v, a, "|"); o = "["; for (i = 1; i <= n; i++) o = o (i > 1 ? "," : "") "\"" esc(map(a[i])) "\""; return o "]" }
        return "\"" esc(t == "e" ? v : map(v)) "\""
    }
    BEGIN { nf = split(spec, s, ","); for (i = 1; i <= nf; i++) { split(s[i], p, ":"); name[i] = p[1]; typ[i] = p[2] } map_load(mapf); printf "[" }
    {
        printf "%s{", (NR > 1 ? "," : "")
        for (i = 1; i <= nf; i++) printf "%s\"%s\":%s", (i > 1 ? "," : ""), name[i], val(typ[i], $i)
        printf "}"
    }
    END { printf "]" }' "$1"
}
