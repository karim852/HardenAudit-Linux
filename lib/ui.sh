# shellcheck shell=sh
# HardenAudit for Linux - console output.
# Animated on an interactive terminal: banner, one line per step with a scanning beam while it
# runs, findings per category, animated result gauges. Plain lines everywhere else (pipe or file,
# CI, TERM=dumb, NO_COLOR, --plain or HA_PLAIN=1), exactly as before.
# Display only: nothing here changes what is collected or written to the report.

UI=0; UI_SPID=""; UI_ACTIVE=0; UI_COLS=80

ui_init() {
    UI=0
    [ "${PLAIN:-0}" = 1 ] && return 0
    [ "${HA_PLAIN:-0}" = 1 ] && return 0
    [ -n "${NO_COLOR:-}" ] && return 0
    [ -n "${CI:-}" ] && return 0
    [ -t 1 ] || return 0
    case "${TERM:-dumb}" in dumb|'') return 0 ;; esac
    UI_COLS=$(stty size 2>/dev/null </dev/tty | awk '{ print $2 }')
    # a terminal that reports no size (0: some docker exec / serial consoles) uses COLUMNS, then 80
    case "$UI_COLS" in ''|*[!0-9]*|0) UI_COLS=${COLUMNS:-80} ;; esac
    case "$UI_COLS" in ''|*[!0-9]*|0) UI_COLS=80 ;; esac
    [ "$UI_COLS" -lt 50 ] && return 0
    [ "$UI_COLS" -gt 100 ] && UI_COLS=100
    UI=1
    _e=$(printf '\033')
    C_R="${_e}[0m"; C_B="${_e}[1;97m"; C_T="${_e}[0;37m"; C_D="${_e}[0;90m"
    case "${COLORTERM:-}" in
        truecolor|24bit)
            C_A="${_e}[38;2;255;154;60m"; C_OK="${_e}[38;2;90;212;154m"; C_LOW="${_e}[38;2;125;211;252m"
            C_MED="${_e}[38;2;246;179;87m"; C_HIGH="${_e}[38;2;255;122;127m"; C_CRIT="${_e}[38;2;201;161;245m" ;;
        *)
            C_A="${_e}[38;5;208m"; C_OK="${_e}[38;5;78m"; C_LOW="${_e}[38;5;117m"
            C_MED="${_e}[38;5;215m"; C_HIGH="${_e}[38;5;210m"; C_CRIT="${_e}[38;5;183m" ;;
    esac
    C_WARN=$C_MED
    # Unicode only when the auditor's locale is UTF-8 (the script itself runs with LC_ALL=C)
    case "${HA_LOCALE:-}" in
        *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*)
            G_DONE='■'; G_WARN='▲'; G_FAIL='×'; G_DOT='·'; G_RULE='─'; G_FULL='█'; G_EMPTY='░'
            UI_FRAMES='█······· ▓█······ ▒▓█····· ░▒▓█···· ·░▒▓█··· ··░▒▓█·· ···░▒▓█· ····░▒▓█ ·······█ ······█▓ ·····█▓▒ ····█▓▒░ ···█▓▒░· ··█▓▒░·· ·█▓▒░··· █▓▒░····'
            G_SH1='▄████████▄'; G_SH2='██      ██'; G_SH3='██  ██  ██'; G_SH4='▀█▄ ██ ▄█▀'; G_SH5='  ▀█▄▄█▀  '; G_SH6='    ▀▀    ' ;;
        *)
            G_DONE='+'; G_WARN='!'; G_FAIL='x'; G_DOT='.'; G_RULE='-'; G_FULL='#'; G_EMPTY='.'
            UI_FRAMES='#....... +#...... :+#..... .:+#.... ..:+#... ...:+#.. ....:+#. .....:+# .......# ......#+ .....#+: ....#+:. ...#+:.. ..#+:... .#+:.... #+:.....'
            G_SH1='.########.'; G_SH2='##      ##'; G_SH3='##  ##  ##'; G_SH4="'#. ## .#'"; G_SH5="  '#..#'  "; G_SH6="    ''    " ;;
    esac
    UI_TICK=1; sleep 0.05 2>/dev/null && UI_TICK=0.08
    UI_MS=0; case "$(date +%N 2>/dev/null)" in [0-9]*) UI_MS=1 ;; esac
    printf '\033[?25l'
}

# Restores the terminal (cursor, colours); called on exit and on Ctrl+C.
ui_cleanup() {
    [ "$UI" = 1 ] || return 0
    _ui_pause
    UI_ACTIVE=0
    printf '%s\033[?25h' "$C_R"
}

_ui_now_ms() { if [ "$UI_MS" = 1 ]; then date +%s%N | cut -c1-13; else echo "$(( $(date +%s) * 1000 ))"; fi; }
_ui_fmt_ms() {  # 850 -> 850ms, 4200 -> 4.2s, 125000 -> 2m05s
    if [ "$1" -lt 1000 ]; then if [ "$UI_MS" = 1 ]; then printf '%sms' "$1"; else printf '<1s'; fi
    elif [ "$1" -lt 60000 ]; then if [ "$UI_MS" = 1 ]; then printf '%s.%ss' "$(( $1 / 1000 ))" "$(( ($1 % 1000) / 100 ))"; else printf '%ss' "$(( $1 / 1000 ))"; fi
    else printf '%sm%02ds' "$(( $1 / 60000 ))" "$(( ($1 / 1000) % 60 ))"; fi
}
_ui_cut() { printf '%s' "$1" | cut -c1-"$2"; }   # labels are ASCII: byte cut is safe

ui_line() { [ "$UI" = 1 ] && printf '%s\n' "$*"; }

ui_banner() {
    if [ "$UI" != 1 ]; then
        echo "================================================================================"
        echo "  HardenAudit for Linux $VERSION - read-only security audit"
        echo "================================================================================"
        return 0
    fi
    echo
    _n=0
    for _l in "$G_SH1" "$G_SH2" "$G_SH3" "$G_SH4" "$G_SH5" "$G_SH6"; do
        _n=$((_n + 1))
        printf '    %s%s%s     ' "$C_A" "$_l" "$C_R"
        case "$_n" in
            1) printf '%s' "$C_B"
               for _c in H a r d e n A u d i t; do printf '%s' "$_c"; [ "$UI_TICK" = 1 ] || sleep 0.01; done
               printf '%s  %s%s\n' "$C_R$C_D" "$VERSION" "$C_R" ;;
            2) printf '%sLinux security audit%s\n' "$C_A" "$C_R" ;;
            3) if [ "$UI_COLS" -ge 66 ]; then printf '%sread-only %s nothing is changed on this host%s\n' "$C_D" "$G_DOT" "$C_R"; else printf '%sread-only%s\n' "$C_D" "$C_R"; fi ;;
            *) echo ;;
        esac
        [ "$UI_TICK" = 1 ] || sleep 0.04
    done
    echo
}

ui_info() {  # ui_info KEY VALUE [colour]
    [ "$UI" = 1 ] || return 0
    _v=$2; [ ${#_v} -gt $((UI_COLS - 12)) ] && _v="$(_ui_cut "$_v" $((UI_COLS - 13))).";
    printf '  %s%-9s%s%s%s%s\n' "$C_D" "$1" "$C_R" "${3:-$C_T}" "$_v" "$C_R"
}

ui_warn() {  # message line under the current step (word-wrapped)
    if [ "$UI" != 1 ]; then echo "  WARNING: $*"; return 0; fi
    _ui_pause
    printf '%s\n' "$*" | fold -s -w $((UI_COLS - 9)) | awk -v m="$G_WARN" -v c="$C_WARN" -v r="$C_R" 'NR==1 { printf "     %s%s %s%s\n", c, m, $0, r; next } { printf "       %s%s%s\n", c, $0, r }'
    _ui_resume
}

ui_section() {
    [ "$UI" = 1 ] || return 0
    _t=" $(printf '%s' "$1" | tr 'a-z' 'A-Z') "; _w=$((UI_COLS - 6 - ${#_t})); [ "$_w" -gt 72 ] && _w=72
    _r=""; _i=0; while [ "$_i" -lt "$_w" ]; do _r="$_r$G_RULE"; _i=$((_i + 1)); done
    printf '\n  %s%s%s%s%s%s%s\n' "$C_D" "$G_RULE$G_RULE" "$C_A" "$_t" "$C_D" "$_r" "$C_R"
}

# The spinner runs in a background subshell; it reads the step's sub-label from $W/ui_sub
# (written by say) and, for Lynis, the section in progress from Lynis's console log.
_ui_spin() {  # _ui_spin LABEL START_EPOCH WATCHFILE
    trap 'exit 0' TERM INT HUP
    _lab=$1; _t0=$2; _watch=$3; _i=0; _sub=""; _subc=""
    _room=$((UI_COLS - 24))
    _labc=$(_ui_cut "$_lab" "$_room")
    while :; do
        for _f in $UI_FRAMES; do
            if [ $((_i % 6)) -eq 0 ]; then
                _sub=""
                [ -s "$W/ui_sub" ] && _sub=$(head -c 200 "$W/ui_sub")
                if [ -n "$_watch" ] && [ -s "$_watch" ]; then
                    _sec=$(sed -n 's/^\[+\] //p' "$_watch" 2>/dev/null | tail -1)
                    [ -n "$_sec" ] && _sub=$_sec
                fi
                _rem=$((_room - ${#_labc} - 2)); _subc=""
                [ -n "$_sub" ] && [ "$_rem" -gt 4 ] && _subc="  $(_ui_cut "$_sub" "$_rem")"
            fi
            _el=$(( $(date +%s) - _t0 )); if [ "$_el" -ge 60 ]; then _el="$((_el / 60))m$(printf '%02d' $((_el % 60)))s"; else _el="${_el}s"; fi
            printf '\r  %s%s%s  %s%s%s%s%s  %s%s\033[K' "$C_A" "$_f" "$C_R" "$C_B" "$_labc" "$C_R" "$C_D" "$_subc" "$_el" "$C_R"
            _i=$((_i + 1))
            sleep "$UI_TICK"
        done
    done
}

ui_step() {  # ui_step LABEL [WATCHFILE]
    if [ "$UI" != 1 ]; then say "$1"; return 0; fi
    [ "$UI_ACTIVE" = 1 ] && ui_done
    UI_LABEL=$1; UI_WATCH=${2:-}; UI_T0=$(_ui_now_ms); UI_ACTIVE=1
    : > "$W/ui_sub"
    _ui_resume
}
# KILL, not TERM: on a step that ends at once, TERM can reach the spinner before its trap is set.
# The signal is then lost and wait never returns.
_ui_pause() { if [ -n "$UI_SPID" ]; then kill -9 "$UI_SPID" 2>/dev/null; wait "$UI_SPID" 2>/dev/null; UI_SPID=""; printf '\r\033[K'; fi; }
_ui_resume() {
    [ "$UI_ACTIVE" = 1 ] || return 0
    _ui_spin "$UI_LABEL" "$(( UI_T0 / 1000 ))" "$UI_WATCH" 2>/dev/null &
    UI_SPID=$!
}

ui_done() {  # ui_done [ok|warn|fail] [NOTE] [NOTE_COLOUR]
    [ "$UI" = 1 ] || return 0
    [ "$UI_ACTIVE" = 1 ] || return 0
    _ui_pause; UI_ACTIVE=0
    _el=$(_ui_fmt_ms $(( $(_ui_now_ms) - UI_T0 )))
    case "${1:-ok}" in warn) _m="$C_WARN$G_WARN" ;; fail) _m="$C_HIGH$G_FAIL" ;; *) _m="$C_A$G_DONE" ;; esac
    _col=36; [ $((UI_COLS - 38)) -lt "$_col" ] && _col=$((UI_COLS - 38)); [ "$_col" -lt 16 ] && _col=16
    _lab=$UI_LABEL; [ ${#_lab} -gt $((_col - 2)) ] && _lab="$(_ui_cut "$_lab" $((_col - 3)))."
    _lead=""; _i=${#_lab}; while [ "$_i" -lt "$_col" ]; do _lead="$_lead$G_DOT"; _i=$((_i + 1)); done
    _note=${2:-}; _room=$((UI_COLS - _col - 9 - ${#_el} - 2)); [ ${#_note} -gt "$_room" ] && _note="$(_ui_cut "$_note" $((_room - 1)))."
    printf '  %s%s  %s%s %s%s %s%s%s  %s%s%s\n' "$_m" "$C_R" "$C_T" "$_lab" "$C_D" "$_lead" "${3:-$C_T}" "$_note" "$C_R" "$C_D" "$_el" "$C_R"
    : > "$W/ui_sub"
}

# Findings per category (from findings.tsv): counts, then the High / Critical ones listed.
ui_categories() {
    [ "$UI" = 1 ] || return 0
    _col=36; [ $((UI_COLS - 38)) -lt "$_col" ] && _col=$((UI_COLS - 38)); [ "$_col" -lt 16 ] && _col=16
    awk -F '\t' '!seen[$2]++ { print $2 }' "$W/findings.tsv" | while IFS= read -r _cat; do
        awk -F '\t' -v c="$_cat" -v col="$_col" -v w="$UI_COLS" -v A="$C_A" -v R="$C_R" -v T="$C_T" -v D="$C_D" \
            -v CR="$C_CRIT" -v H="$C_HIGH" -v M="$C_MED" -v L="$C_LOW" -v OK="$C_OK" -v gd="$G_DONE" -v gw="$G_WARN" -v dot="$G_DOT" '
            $2==c { n[$4]++; if ($4=="High" || $4=="Critical") { k++; id[k]=$1; nm[k]=$3; sv[k]=$4 } }
            END {
                lab=c; if (length(lab) > col-2) lab=substr(lab,1,col-3) "."
                lead=""; for (i=length(lab); i<col; i++) lead=lead dot
                o=""; len=0
                split("Critical High Medium Low", S, " "); split(CR " " H " " M " " L, C, " ")
                for (j=1; j<=4; j++) if (n[S[j]]) { t=n[S[j]] " " tolower(S[j]); if (len + length(t) + 2 > w - col - 10) break; o=o (o?"  ":"") C[j] t R; len+=length(t)+2 }
                if (o=="") o=(n["Passed"] ? OK "all " n["Passed"] " passed" R : D (n["Info"]+0) " info" R); else o=o "  " D (n["Passed"]+0) " ok" R
                printf "  %s%s%s  %s%s %s%s %s\n", A, gd, R, T, lab, D, lead, o
                for (i=1; i<=k && i<=6; i++) { t=nm[i]; if (length(t) > w-21) t=substr(t,1,w-22) "."; printf "       %s%s %s%-8s %s%s%s\n", (sv[i]=="Critical"?CR:H), gw, D, id[i], (sv[i]=="Critical"?CR:H), t, R }
                if (k > 6) printf "         %s+%d more in the report%s\n", D, k-6, R
            }' "$W/findings.tsv"
        [ "$UI_TICK" = 1 ] || sleep 0.03
    done
}

_ui_bar() {  # _ui_bar FILLED TOTAL COLOUR
    _o="$3"; _i=0; while [ "$_i" -lt "$1" ]; do _o="$_o$G_FULL"; _i=$((_i + 1)); done
    _o="$_o$C_D"; while [ "$_i" -lt "$2" ]; do _o="$_o$G_EMPTY"; _i=$((_i + 1)); done
    printf '%s%s' "$_o" "$C_R"
}

# ui_gauge KEY VALUE MAX SUFFIX LABEL: bar that fills while the number counts up
ui_gauge() {
    [ "$UI" = 1 ] || return 0
    _key=$1; _val=$2; _max=$3; _suf=$4; _lab=$5
    _cells=26; [ $((UI_COLS - 44)) -lt "$_cells" ] && _cells=$((UI_COLS - 44)); [ "$_cells" -lt 8 ] && _cells=8
    _int=${_val%%.*}; case "$_int" in ''|*[!0-9]*) _int=0 ;; esac
    _p=$(( _int * 100 / _max ))
    if [ "$_p" -ge 80 ]; then _c=$C_OK; elif [ "$_p" -ge 65 ]; then _c=$C_MED; else _c=$C_HIGH; fi
    _steps=14; [ "$UI_TICK" = 1 ] && _steps=1; _s=1
    while [ "$_s" -le "$_steps" ]; do
        # ease-out: 1 - (1 - s/steps)^2
        _k=$(( 1000 - (1000 * (_steps - _s) * (_steps - _s)) / (_steps * _steps) ))
        _f=$(( _int * _cells * _k / (_max * 1000) )); _v=$(( _int * _k / 1000 ))
        [ "$_s" -eq "$_steps" ] && _v=$_val
        printf '\r  %s%-9s%s%s%6s%s%s %-5s ' "$C_D" "$_key" "$C_R" "$C_B" "$_v" "$C_R" "$C_D" "$_suf"
        _ui_bar "$_f" "$_cells" "$_c"
        [ "$_s" -eq "$_steps" ] && printf '  %s%s%s' "$_c" "$_lab" "$C_R"
        _s=$((_s + 1)); [ "$_steps" -gt 1 ] && sleep 0.03
    done
    printf '\033[K\n'
}

ui_severity_strip() {  # ui_severity_strip CRIT HIGH MED LOW PASSED INFO
    [ "$UI" = 1 ] || return 0
    _t=$(( $1 + $2 + $3 + $4 + $5 )); [ "$_t" -gt 0 ] || return 0
    _w=40; [ $((UI_COLS - 14)) -lt "$_w" ] && _w=$((UI_COLS - 14))
    printf '  %s%-9s%s' "$C_D" "findings" "$C_R"
    for _p in "$1:$C_CRIT" "$2:$C_HIGH" "$3:$C_MED" "$4:$C_LOW" "$5:$C_OK"; do
        _n=${_p%%:*}; _c=${_p#*:}; _k=$(( _n * _w / _t )); [ "$_n" -gt 0 ] && [ "$_k" -lt 1 ] && _k=1
        [ "$_k" -gt 0 ] && _ui_bar "$_k" "$_k" "$_c"
    done
    printf '\n           '
    _used=11
    for _p in "$1:$C_CRIT:critical" "$2:$C_HIGH:high" "$3:$C_MED:medium" "$4:$C_LOW:low" "$5:$C_OK:passed"; do
        _n=${_p%%:*}; _r=${_p#*:}; _c=${_r%%:*}; _lb=${_r#*:}; _txt=" $_n $_lb   "
        if [ $((_used + 1 + ${#_txt})) -gt "$UI_COLS" ]; then printf '\n           '; _used=11; fi
        printf '%s%s%s%s' "$_c" "$G_DONE" "$C_R" "$_txt"; _used=$((_used + 1 + ${#_txt}))
    done
    if [ "$6" -gt 0 ]; then
        [ $((_used + 6 + ${#6})) -gt "$UI_COLS" ] && printf '\n           '
        printf '%s+%s info%s' "$C_D" "$6" "$C_R"
    fi
    echo
}
