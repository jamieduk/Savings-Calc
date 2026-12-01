#!/usr/bin/env bash
#
# Savings Calculator (Bash)
#
# Multiple savings goals, each with its own target, monthly amount, target time
# and full-screen dark countdown.
#
# Data layout (shared with savings.py):
#   data.dat      base64(AES-256-CBC(password, goals record))
#   password.txt  salted SHA-512 crypt hash, base64 encoded
#   settings.json non-secret preferences
#
# Goals record (inside data.dat):
#   version=2
#   goal=<id>|<name>|<target>|<monthly>|<time>|<created>|<updated>
#   updated=<iso>
#
# Older JSON data files (version 1) are migrated automatically.
#
# Requires: bash, openssl, GNU date (standard on Linux).

set -uo pipefail

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DATA_FILE="$BASE_DIR/data.dat"
PASSWORD_FILE="$BASE_DIR/password.txt"
SETTINGS_FILE="$BASE_DIR/settings.json"

OPENSSL="${OPENSSL:-openssl}"
DEFAULT_PASSWORD="12345678"
KDF_ITERATIONS=100000
HASH_ALGO="sha512crypt"
DATA_VERSION=2

export LC_NUMERIC=C

# Make ${#text} count characters for box drawing / block glyphs.
if ! locale charmap 2>/dev/null | grep -qi 'utf-8'; then
    for loc in C.UTF-8 C.utf8 en_US.UTF-8 en_GB.UTF-8; do
        if locale -a 2>/dev/null | grep -qx "$loc"; then
            export LC_CTYPE="$loc"
            break
        fi
    done
fi

CURRENCY="£"
GOALS=()
DATA_UPDATED=""
CURRENT_PASSWORD=""

# Current goal fields (set by goal_parse)
G_ID=""; G_NAME=""; G_TARGET=""; G_MONTHLY=""; G_TIME=""; G_CREATED=""; G_UPDATED=""

# Calculation results (set by calc_values)
C_ERROR=""
C_REACHED=0
C_TARGET="0.00"
C_MONTHLY="0.00"
C_TIME="00:00"
C_EXACT="0"
C_FULL=0
C_REMAINING=0
C_DEPOSITS=0
C_FINAL="0.00"
C_TARGET_ISO=""
C_TARGET_DISPLAY=""
C_FINAL_DISPLAY=""
C_TARGET_EPOCH=""
C_CREATED_EPOCH=""

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

clear_screen() {
    [ -t 1 ] && clear 2>/dev/null
    return 0
}

pause() {
    read -r -p "Press Enter to continue..." _ || true
}

b64_encode() {
    base64 | tr -d '\n'
}

b64_decode() {
    base64 -d 2>/dev/null
}

now_iso() {
    date +%Y-%m-%dT%H:%M:%S
}

money() {
    printf '%s%.2f' "$CURRENCY" "$1"
}

gen_id() {
    "$OPENSSL" rand -hex 4 2>/dev/null || date +%s%N | cut -c1-8
}

sanitize_name() {
    local name="$1"
    name="${name//|//}"
    name="${name//$'\n'/ }"
    name="${name//$'\r'/ }"
    name=$(printf '%s' "$name" | tr -s ' ' | sed 's/^ *//; s/ *$//')
    [ -n "$name" ] || name="My goal"
    printf '%.60s' "$name"
}

# --------------------------------------------------------------------------- #
# settings.json
# --------------------------------------------------------------------------- #

load_settings() {
    CURRENCY="£"
    if [ -f "$SETTINGS_FILE" ]; then
        local found
        found=$(sed -n 's/.*"currency"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$SETTINGS_FILE" | head -n 1)
        [ -n "$found" ] && CURRENCY="$found"
    fi
}

save_settings() {
    local now="$1"
    {
        printf '{\n'
        printf '  "version": 1,\n'
        printf '  "currency": "%s",\n' "$CURRENCY"
        printf '  "default_target_time": "00:00",\n'
        printf '  "last_saved": "%s"\n' "$now"
        printf '}\n'
    } > "$SETTINGS_FILE"
}

# --------------------------------------------------------------------------- #
# password hashing + verification
# --------------------------------------------------------------------------- #

gen_salt() {
    "$OPENSSL" rand -hex 8
}

hash_with_salt() { # password salt
    printf '%s' "$1" | "$OPENSSL" passwd -6 -salt "$2" -stdin
}

write_password_file() { # password
    local password="$1" salt hash encoded
    salt=$(gen_salt) || return 1
    hash=$(hash_with_salt "$password" "$salt") || return 1
    [ -n "$hash" ] || return 1
    encoded=$(printf '%s' "$hash" | b64_encode)
    printf '%s\n%s\n' "$HASH_ALGO" "$encoded" > "$PASSWORD_FILE"
    chmod 600 "$PASSWORD_FILE" 2>/dev/null || true
}

read_password_hash() {
    local algo encoded
    [ -f "$PASSWORD_FILE" ] || return 1
    algo=$(sed -n '1p' "$PASSWORD_FILE")
    encoded=$(sed -n '2p' "$PASSWORD_FILE")
    [ "$algo" = "$HASH_ALGO" ] || return 1
    [ -n "$encoded" ] || return 1
    printf '%s' "$encoded" | b64_decode
}

verify_password() { # password
    local password="$1" stored salt candidate
    stored=$(read_password_hash) || return 1
    salt=$(printf '%s' "$stored" | cut -d'$' -f3)
    [ -n "$salt" ] || return 1
    candidate=$(hash_with_salt "$password" "$salt") || return 1
    [ "$candidate" = "$stored" ]
}

# --------------------------------------------------------------------------- #
# encryption
# --------------------------------------------------------------------------- #

encrypt_file() { # plain out password
    printf '%s\n' "$3" | "$OPENSSL" enc \
        -aes-256-cbc -pbkdf2 -iter "$KDF_ITERATIONS" -md sha256 -salt \
        -pass stdin -in "$1" -out "$2"
}

decrypt_file() { # cipher out password
    printf '%s\n' "$3" | "$OPENSSL" enc -d \
        -aes-256-cbc -pbkdf2 -iter "$KDF_ITERATIONS" -md sha256 \
        -pass stdin -in "$1" -out "$2"
}

# --------------------------------------------------------------------------- #
# goals data
# --------------------------------------------------------------------------- #

goal_parse() { # record
    IFS='|' read -r G_ID G_NAME G_TARGET G_MONTHLY G_TIME G_CREATED G_UPDATED <<< "$1"
}

goal_build() {
    printf '%s|%s|%s|%s|%s|%s|%s' \
        "$G_ID" "$G_NAME" "$G_TARGET" "$G_MONTHLY" "$G_TIME" "$G_CREATED" "$G_UPDATED"
}

parse_plaintext_goals() { # file
    GOALS=()
    DATA_UPDATED=""
    local first line record
    first=$(head -c 1 "$1" 2>/dev/null)

    if [ "$first" = "{" ]; then
        # Version 1 JSON migration.
        local target monthly target_time updated
        target=$(sed -n 's/.*"target_amount"[[:space:]]*:[[:space:]]*\([0-9.][0-9.]*\).*/\1/p' "$1" | head -n 1)
        monthly=$(sed -n 's/.*"monthly_amount"[[:space:]]*:[[:space:]]*\([0-9.][0-9.]*\).*/\1/p' "$1" | head -n 1)
        target_time=$(sed -n 's/.*"target_time"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n 1)
        updated=$(sed -n 's/.*"updated"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n 1)
        target="${target:-0}"
        monthly="${monthly:-0}"
        target_time="${target_time:-00:00}"
        updated="${updated:-$(now_iso)}"
        if awk -v t="$target" -v m="$monthly" 'BEGIN{exit !(t > 0 || m > 0)}'; then
            G_ID=$(gen_id)
            G_NAME="My goal"
            G_TARGET=$(printf '%.2f' "$target")
            G_MONTHLY=$(printf '%.2f' "$monthly")
            G_TIME="$target_time"
            G_CREATED="$updated"
            G_UPDATED=$(now_iso)
            GOALS+=("$(goal_build)")
        fi
        DATA_UPDATED="$updated"
        return 0
    fi

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            goal=*)
                record="${line#goal=}"
                if [ "$(printf '%s' "$record" | awk -F'|' '{print NF}')" -ge 7 ]; then
                    GOALS+=("$record")
                fi
                ;;
            updated=*)
                DATA_UPDATED="${line#updated=}"
                ;;
        esac
    done < "$1"
}

save_data() { # password
    local password="$1"
    local now tmp_plain tmp_enc encoded record
    now=$(now_iso)

    tmp_plain=$(mktemp) || return 1
    tmp_enc=$(mktemp) || { rm -f "$tmp_plain"; return 1; }

    {
        printf 'version=%d\n' "$DATA_VERSION"
        for record in "${GOALS[@]}"; do
            printf 'goal=%s\n' "$record"
        done
        printf 'updated=%s\n' "$now"
    } > "$tmp_plain"

    if ! encrypt_file "$tmp_plain" "$tmp_enc" "$password"; then
        rm -f "$tmp_plain" "$tmp_enc"
        return 1
    fi

    encoded=$(b64_encode < "$tmp_enc")
    printf '%s\n' "$encoded" > "$DATA_FILE"
    chmod 600 "$DATA_FILE" 2>/dev/null || true

    rm -f "$tmp_plain" "$tmp_enc"
    DATA_UPDATED="$now"
    save_settings "$now"
}

load_data() { # password
    local password="$1" tmp_plain tmp_enc
    if [ ! -f "$DATA_FILE" ]; then
        GOALS=()
        DATA_UPDATED=""
        return 0
    fi

    tmp_plain=$(mktemp) || return 1
    tmp_enc=$(mktemp) || { rm -f "$tmp_plain"; return 1; }

    if ! b64_decode < "$DATA_FILE" > "$tmp_enc" || [ ! -s "$tmp_enc" ]; then
        rm -f "$tmp_plain" "$tmp_enc"
        return 1
    fi
    if ! decrypt_file "$tmp_enc" "$tmp_plain" "$password"; then
        rm -f "$tmp_plain" "$tmp_enc"
        return 1
    fi

    parse_plaintext_goals "$tmp_plain"
    rm -f "$tmp_plain" "$tmp_enc"
    return 0
}

# --------------------------------------------------------------------------- #
# inputs
# --------------------------------------------------------------------------- #

read_amount() { # prompt -> prints amount; 0 ok, 2 cancelled, 1 invalid
    local prompt="$1" raw cleaned
    read -r -p "$prompt ($CURRENCY): " raw || return 1
    cleaned=$(printf '%s' "$raw" | tr -d '£$, ')
    cleaned="${cleaned//[[:space:]]/}"
    if [ -z "$cleaned" ]; then
        return 2
    fi
    if [[ ! "$cleaned" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
        return 1
    fi
    printf '%.2f' "$cleaned"
}

read_optional_amount() { # prompt -> blank means 0
    local prompt="$1" raw cleaned
    read -r -p "$prompt ($CURRENCY, blank = 0): " raw || return 1
    cleaned=$(printf '%s' "$raw" | tr -d '£$, ')
    cleaned="${cleaned//[[:space:]]/}"
    if [ -z "$cleaned" ]; then
        printf '0.00'
        return 0
    fi
    if [[ ! "$cleaned" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
        return 1
    fi
    printf '%.2f' "$cleaned"
}

read_time() { # [current] -> normalized HH:MM; blank = 00:00
    local current="${1:-00:00}" raw hour minute
    read -r -p "Target time HH:MM (blank = 00:00) [${current}]: " raw || return 1
    raw="${raw//[[:space:]]/}"
    if [ -z "$raw" ]; then
        printf '00:00'
        return 0
    fi
    if [[ ! "$raw" =~ ^([0-9]{1,2}):([0-9]{2})$ ]]; then
        return 1
    fi
    hour=$((10#${BASH_REMATCH[1]}))
    minute=$((10#${BASH_REMATCH[2]}))
    if [ "$hour" -gt 23 ] || [ "$minute" -gt 59 ]; then
        return 1
    fi
    printf '%02d:%02d' "$hour" "$minute"
}

# --------------------------------------------------------------------------- #
# calculation
# --------------------------------------------------------------------------- #

calc_values() { # target monthly time created_iso
    local target="$1" monthly="$2" target_time="$3" created_iso="$4"
    local today base dim target_iso dep_iso
    local exact full frac deposits final remaining

    C_ERROR=""
    C_REACHED=0
    C_TARGET="$target"
    C_MONTHLY="$monthly"
    C_TIME="$target_time"

    today=$(date +%Y-%m-%d)

    if awk -v t="$target" 'BEGIN{exit !(t <= 0)}'; then
        C_REACHED=1
        C_TARGET_ISO="$today"
        C_TARGET_DISPLAY=$(date -d "$today" +%d/%m/%Y)
        C_FINAL_DISPLAY="$C_TARGET_DISPLAY"
        C_TARGET_EPOCH=$(date -d "$today $target_time" +%s 2>/dev/null || date +%s)
        C_CREATED_EPOCH=$(date -d "$created_iso" +%s 2>/dev/null || date +%s)
        C_EXACT="0"
        C_FULL=0
        C_REMAINING=0
        C_DEPOSITS=0
        C_FINAL="0.00"
        return 0
    fi

    if awk -v m="$monthly" 'BEGIN{exit !(m <= 0)}'; then
        C_ERROR="Set a monthly savings amount greater than zero first."
        return 1
    fi

    read -r exact full frac deposits final < <(awk \
        -v t="$target" -v m="$monthly" 'BEGIN{
            exact = t / m;
            full = int(exact + 1e-9);
            frac = exact - full;
            if (frac < 1e-9) frac = 0;
            deposits = int(exact + 1 - 1e-9);
            if (deposits < 1) deposits = 1;
            final = t - (deposits - 1) * m;
            if (final < 0) final = 0;
            printf "%.10f %d %.10f %d %.2f\n", exact, full, frac, deposits, final;
        }')

    if [ "$full" -eq 0 ]; then
        base="$today"
    else
        base=$(date -d "$today +$full months" +%Y-%m-%d)
    fi

    dim=$(date -d "$(date -d "$base +1 month" +%Y-%m-01) -1 day" +%d)
    remaining=$(awk -v f="$frac" -v d="$dim" 'BEGIN{
        r = int(f * d + 0.999999999);
        if (f <= 0) r = 0;
        print r;
    }')

    target_iso=$(date -d "$base +$remaining days" +%Y-%m-%d)
    dep_iso=$(date -d "$today +$deposits months" +%Y-%m-%d)

    C_EXACT="$exact"
    C_FULL="$full"
    C_REMAINING="$remaining"
    C_DEPOSITS="$deposits"
    C_FINAL="$final"
    C_TARGET_ISO="$target_iso"
    C_TARGET_DISPLAY=$(date -d "$target_iso" +%d/%m/%Y)
    C_FINAL_DISPLAY=$(date -d "$dep_iso" +%d/%m/%Y)
    C_TARGET_EPOCH=$(date -d "$target_iso $target_time" +%s 2>/dev/null || date +%s)
    C_CREATED_EPOCH=$(date -d "$created_iso" +%s 2>/dev/null || date +%s)
    return 0
}

show_calculation() { # record
    goal_parse "$1"
    echo
    printf 'Goal: %s\n' "$G_NAME"
    if ! calc_values "$G_TARGET" "$G_MONTHLY" "$G_TIME" "$G_CREATED"; then
        printf '! %s\n' "$C_ERROR"
        return
    fi
    if [ "$C_REACHED" -eq 1 ]; then
        echo "Target already reached (target is zero or unset)."
        printf 'Target date: %s at %s\n' "$C_TARGET_DISPLAY" "$C_TIME"
        return
    fi

    local deposit_word="months"
    [ "$C_DEPOSITS" -eq 1 ] && deposit_word="month"

    printf 'Target amount:        %s\n' "$(money "$C_TARGET")"
    printf 'Monthly savings:      %s\n' "$(money "$C_MONTHLY")"
    echo
    printf 'Exact time:           %.2f months\n' "$C_EXACT"
    printf 'Rounded up:           %d %s\n' "$C_DEPOSITS" "$deposit_word"
    local month_word="months"
    [ "$C_FULL" -eq 1 ] && month_word="month"
    if [ "$C_REMAINING" -gt 0 ] && [ "$C_FULL" -eq 0 ]; then
        printf 'Breakdown:            %d days (days rounded up)\n' "$C_REMAINING"
    elif [ "$C_REMAINING" -gt 0 ]; then
        printf 'Breakdown:            %d %s and %d days (days rounded up)\n' "$C_FULL" "$month_word" "$C_REMAINING"
    else
        printf 'Breakdown:            %d %s\n' "$C_FULL" "$month_word"
    fi
    printf 'Monthly deposits:     %d (final payment %s)\n' "$C_DEPOSITS" "$(money "$C_FINAL")"
    echo
    printf 'Expected date:        %s at %s\n' "$C_TARGET_DISPLAY" "$C_TIME"
    printf 'After final deposit:  %s at %s\n' "$C_FINAL_DISPLAY" "$C_TIME"
}

goal_status() { # record -> short status string
    goal_parse "$1"
    if ! calc_values "$G_TARGET" "$G_MONTHLY" "$G_TIME" "$G_CREATED"; then
        printf '(set target & monthly)'
        return
    fi
    if [ "$C_REACHED" -eq 1 ]; then
        printf 'reached'
        return
    fi
    printf '%s %s' "$C_TARGET_DISPLAY" "$C_TIME"
}

# --------------------------------------------------------------------------- #
# countdown helpers
# --------------------------------------------------------------------------- #

plural() { [ "$1" -eq 1 ] && printf '' || printf 's'; }

human_duration() {
    local total="$1" d h m s out=""
    d=$((total / 86400)); total=$((total % 86400))
    h=$((total / 3600)); total=$((total % 3600))
    m=$((total / 60)); s=$((total % 60))
    if [ "$d" -gt 0 ]; then out="$d day$(plural "$d")"; fi
    if [ "$h" -gt 0 ]; then [ -n "$out" ] && out+=", "; out+="$h hour$(plural "$h")"; fi
    if [ -z "$out" ] && [ "$m" -gt 0 ]; then out="$m minute$(plural "$m")"; fi
    if [ -z "$out" ]; then out="$s second$(plural "$s")"; fi
    printf '%s' "$out"
}

repeat_char() { # count char
    local count="$1" char="$2" out=""
    printf -v out '%*s' "$count" ''
    printf '%s' "${out// /$char}"
}

center_text() { # width text
    local width="$1" text="$2"
    local len=${#text} left right
    if [ "$len" -ge "$width" ]; then
        printf '%s' "$text"
        return
    fi
    left=$(( (width - len) / 2 ))
    right=$(( width - len - left ))
    printf '%*s%s%*s' "$left" '' "$text" "$right" ''
}

glyph_row() { # char row
    local ch="$1" row="$2"
    case "$ch" in
        0) case "$row" in 0|4) printf '████';; *) printf '█  █';; esac ;;
        1) printf '  █ ' ;;
        2) case "$row" in 0|2|4) printf '████';; 1) printf '   █';; 3) printf '█   ';; esac ;;
        3) case "$row" in 0|2|4) printf '████';; *) printf '   █';; esac ;;
        4) case "$row" in 0|1) printf '█  █';; 2) printf '████';; *) printf '   █';; esac ;;
        5) case "$row" in 0|2|4) printf '████';; 1) printf '█   ';; 3) printf '   █';; esac ;;
        6) case "$row" in 0|2|4) printf '████';; 1) printf '█   ';; 3) printf '█  █';; esac ;;
        7) case "$row" in 0) printf '████';; *) printf '   █';; esac ;;
        8) case "$row" in 0|2|4) printf '████';; *) printf '█  █';; esac ;;
        9) case "$row" in 0|2|4) printf '████';; 1) printf '█  █';; 3) printf '   █';; esac ;;
        *) printf '    ' ;;
    esac
}

colon_row() {
    case "$1" in
        1|3) printf '█' ;;
        *) printf ' ' ;;
    esac
}

build_number() { # number -> NUMROWS[0..4], NUMW
    local number="$1" i row ch
    NUMROWS=("" "" "" "" "")
    for ((i = 0; i < ${#number}; i++)); do
        ch="${number:i:1}"
        for row in 0 1 2 3 4; do
            [ -n "${NUMROWS[$row]}" ] && NUMROWS[$row]+=" "
            NUMROWS[$row]+="$(glyph_row "$ch" "$row")"
        done
    done
    NUMW=$(( ${#number} * 5 - 1 ))
}

setup_colors() {
    local ct="${COLORTERM:-}"
    ct="${ct,,}"
    RESET=$'\e[0m'
    BOLD=$'\e[1m'
    NOBOLD=$'\e[22m'
    HIDE_CURSOR=$'\e[?25l'
    SHOW_CURSOR=$'\e[?25h'
    ALT_SCREEN=$'\e[?1049h'
    LEAVE_ALT=$'\e[?1049l'

    if [[ "$ct" == *truecolor* || "$ct" == *24bit* ]]; then
        SCREEN_BG=$'\e[48;2;8;10;16m'
        PANEL_BG=$'\e[48;2;14;18;28m'
        BORDER_FG=$'\e[38;2;66;82;108m'
        TEXT_FG=$'\e[38;2;232;240;252m'
        MUTED_FG=$'\e[38;2;126;146;176m'
        ACCENT_FG=$'\e[38;2;86;230;198m'
        DIM_FG=$'\e[38;2;84;100;126m'
    else
        SCREEN_BG=$'\e[48;5;232m'
        PANEL_BG=$'\e[48;5;234m'
        BORDER_FG=$'\e[38;5;240m'
        TEXT_FG=$'\e[38;5;255m'
        MUTED_FG=$'\e[38;5;245m'
        ACCENT_FG=$'\e[38;5;49m'
        DIM_FG=$'\e[38;5;240m'
    fi
}

style_color() {
    case "$1" in
        text) printf '%s' "$TEXT_FG" ;;
        muted) printf '%s' "$MUTED_FG" ;;
        accent) printf '%s' "$ACCENT_FG" ;;
        dim) printf '%s' "$DIM_FG" ;;
        *) printf '%s' "$TEXT_FG" ;;
    esac
}

card_add() { # text style bold
    CARD_TEXT+=("$1")
    CARD_STYLE+=("$2")
    CARD_BOLD+=("$3")
}

build_countdown_lines() {
    CARD_TEXT=()
    CARD_STYLE=()
    CARD_BOLD=()

    local now remaining days hours minutes seconds days_str rem
    now=$(date +%s)
    if [ "$C_REACHED" -eq 1 ]; then
        remaining=0
    else
        remaining=$(( C_TARGET_EPOCH - now ))
        [ "$remaining" -lt 0 ] && remaining=0
    fi

    days=$(( remaining / 86400 ))
    rem=$(( remaining % 86400 ))
    hours=$(( rem / 3600 ))
    rem=$(( rem % 3600 ))
    minutes=$(( rem / 60 ))
    seconds=$(( rem % 60 ))

    if [ "$days" -lt 1000 ]; then
        days_str=$(printf '%03d' "$days")
    else
        days_str="$days"
    fi

    build_number "$days_str";        local -a d_rows=("${NUMROWS[@]}"); local d_w=$NUMW
    build_number "$(printf '%02d' "$hours")";   local -a h_rows=("${NUMROWS[@]}"); local h_w=$NUMW
    build_number "$(printf '%02d' "$minutes")"; local -a m_rows=("${NUMROWS[@]}"); local m_w=$NUMW
    build_number "$(printf '%02d' "$seconds")"; local -a s_rows=("${NUMROWS[@]}"); local s_w=$NUMW

    local -a big=("" "" "" "" "")
    local r
    for r in 0 1 2 3 4; do
        big[$r]="${d_rows[$r]} $(colon_row "$r") ${h_rows[$r]} $(colon_row "$r") ${m_rows[$r]} $(colon_row "$r") ${s_rows[$r]}"
    done

    local label_line
    label_line="$(center_text "$d_w" DAYS)   $(center_text "$h_w" HOURS)   $(center_text "$m_w" MINUTES)   $(center_text "$s_w" SECONDS)"

    local target_line remaining_text detail
    target_line="$C_TARGET_DISPLAY at $C_TIME"
    if [ "$C_REACHED" -eq 1 ] || [ "$remaining" -le 0 ]; then
        remaining_text="TARGET REACHED"
    else
        remaining_text="$(human_duration "$remaining") remaining"
    fi

    detail="$(money "$G_TARGET") target"
    if awk -v m="$G_MONTHLY" 'BEGIN{exit !(m > 0)}'; then
        detail+="   ·   $(money "$G_MONTHLY") / month"
    fi

    local progress=100 total elapsed
    if [ "$C_REACHED" -ne 1 ] && [ -n "$C_TARGET_EPOCH" ] && [ -n "$C_CREATED_EPOCH" ]; then
        total=$(( C_TARGET_EPOCH - C_CREATED_EPOCH ))
        elapsed=$(( now - C_CREATED_EPOCH ))
        if [ "$total" -le 0 ]; then
            progress=100
        else
            progress=$(( elapsed * 100 / total ))
        fi
        [ "$progress" -lt 0 ] && progress=0
        [ "$progress" -gt 100 ] && progress=100
    fi

    local bar_width=38 filled bar
    filled=$(( (progress * bar_width + 50) / 100 ))
    bar="$(repeat_char "$filled" "█")$(repeat_char $((bar_width - filled)) "░")"

    card_add "" text 0
    card_add "TARGET COUNTDOWN" muted 0
    card_add "$G_NAME" text 1
    card_add "" text 0
    for r in 0 1 2 3 4; do
        card_add "${big[$r]}" accent 1
    done
    card_add "$label_line" muted 0
    card_add "" text 0
    card_add "$target_line" text 0
    card_add "$detail" muted 0
    card_add "" text 0
    card_add "$bar" accent 0
    card_add "$remaining_text" muted 0
    card_add "" text 0
    card_add "Press Q to return" dim 0

    local widest=0 line
    for line in "${CARD_TEXT[@]}"; do
        [ "${#line}" -gt "$widest" ] && widest=${#line}
    done

    if [ $(( widest + 6 )) -gt "${MAX_CARD:-80}" ]; then
        CARD_TEXT=()
        CARD_STYLE=()
        CARD_BOLD=()
        local compact_number
        compact_number="$(printf '%s:%02d:%02d:%02d' "$days_str" "$hours" "$minutes" "$seconds")"
        card_add "" text 0
        card_add "TARGET COUNTDOWN" muted 0
        card_add "$G_NAME" text 1
        card_add "" text 0
        card_add "$compact_number" accent 1
        card_add "DAYS  HOURS  MINUTES  SECONDS" muted 0
        card_add "" text 0
        card_add "$target_line" text 0
        card_add "$detail" muted 0
        card_add "" text 0
        card_add "$bar" accent 0
        card_add "$remaining_text" muted 0
        card_add "" text 0
        card_add "Press Q to return" dim 0

        widest=0
        for line in "${CARD_TEXT[@]}"; do
            [ "${#line}" -gt "$widest" ] && widest=${#line}
        done
    fi
    CARD_MAXLEN="$widest"
}

render_ansi_countdown() {
    local cols lines
    cols=$(tput cols 2>/dev/null || echo 80)
    lines=$(tput lines 2>/dev/null || echo 24)
    [ -z "$cols" ] && cols=80
    [ -z "$lines" ] && lines=24
    MAX_CARD=$(( cols - 2 ))
    [ "$MAX_CARD" -lt 20 ] && MAX_CARD=20

    build_countdown_lines

    local inner=$(( CARD_MAXLEN + 2 ))
    local card_w=$(( inner + 4 ))
    if [ "$card_w" -gt $(( cols - 2 )) ]; then
        card_w=$(( cols - 2 ))
        inner=$(( card_w - 4 ))
    fi
    local card_h=$(( ${#CARD_TEXT[@]} + 2 ))

    # Remove blank lines if the terminal is too short.
    while [ "$card_h" -gt $(( lines - 2 )) ]; do
        local i removed=0
        for (( i = ${#CARD_TEXT[@]} - 1; i >= 0; i-- )); do
            if [ -z "${CARD_TEXT[$i]}" ]; then
                unset 'CARD_TEXT[i]' 'CARD_STYLE[i]' 'CARD_BOLD[i]'
                removed=1
                break
            fi
        done
        [ "$removed" -eq 0 ] && break
        CARD_TEXT=("${CARD_TEXT[@]}")
        CARD_STYLE=("${CARD_STYLE[@]}")
        CARD_BOLD=("${CARD_BOLD[@]}")
        card_h=$(( ${#CARD_TEXT[@]} + 2 ))
    done

    local start_row=$(( (lines - card_h) / 2 + 1 ))
    local start_col=$(( (cols - card_w) / 2 + 1 ))
    [ "$start_row" -lt 1 ] && start_row=1
    [ "$start_col" -lt 1 ] && start_col=1

    local blank
    printf -v blank '%*s' "$cols" ''
    local frame="$SCREEN_BG"$'\e[2J'
    local row line
    for (( row = 1; row <= lines; row++ )); do
        printf -v line '\033[%d;1H%s' "$row" "$blank"
        frame+="$line"
    done

    local dashes
    dashes="$(repeat_char $(( card_w - 2 )) "─")"
    printf -v line '\033[%d;%dH%s%s╭%s╮%s' \
        "$start_row" "$start_col" "$PANEL_BG" "$BORDER_FG" "$dashes" "$RESET"
    frame+="$line"

    local i content fg bp
    for (( i = 0; i < ${#CARD_TEXT[@]}; i++ )); do
        content="$(center_text "$inner" "${CARD_TEXT[$i]:0:$inner}")"
        fg="$(style_color "${CARD_STYLE[$i]}")"
        bp=""
        [ "${CARD_BOLD[$i]}" -eq 1 ] && bp="$BOLD"
        printf -v line '\033[%d;%dH%s%s│ %s%s%s%s%s │%s' \
            "$(( start_row + i + 1 ))" "$start_col" \
            "$PANEL_BG" "$BORDER_FG" "$bp" "$fg" "$content" "$NOBOLD" "$BORDER_FG" "$RESET"
        frame+="$line"
    done

    local bottom_row=$(( start_row + ${#CARD_TEXT[@]} + 1 ))
    printf -v line '\033[%d;%dH%s%s╰%s╯%s' \
        "$bottom_row" "$start_col" "$PANEL_BG" "$BORDER_FG" "$dashes" "$RESET"
    frame+="$line"

    printf '%s' "$frame"
}

render_plain_countdown() {
    MAX_CARD=80
    build_countdown_lines
    local inner=$CARD_MAXLEN line
    echo
    for line in "${CARD_TEXT[@]}"; do
        printf '%s\n' "$(center_text "$inner" "$line")"
    done
    echo
}

countdown() { # record
    goal_parse "$1"
    if ! calc_values "$G_TARGET" "$G_MONTHLY" "$G_TIME" "$G_CREATED"; then
        echo
        printf '! %s\n' "$C_ERROR"
        return
    fi

    if [ ! -t 0 ] || [ ! -t 1 ]; then
        render_plain_countdown
        return
    fi

    setup_colors
    local key
    printf '%s%s' "$ALT_SCREEN" "$HIDE_CURSOR"
    COUNTDOWN_QUIT=0
    trap 'COUNTDOWN_QUIT=1' INT TERM
    while [ "${COUNTDOWN_QUIT:-0}" -eq 0 ]; do
        render_ansi_countdown
        if read -r -s -n 1 -t 1 key; then
            case "$key" in
                q|Q|$'\e'|$'\x03') break ;;
            esac
        fi
    done
    trap - INT TERM
    printf '%s%s%s' "$SHOW_CURSOR" "$RESET" "$LEAVE_ALT"
    stty sane 2>/dev/null || true
}

# --------------------------------------------------------------------------- #
# goal editing
# --------------------------------------------------------------------------- #

set_goal_target() { # index
    local index="$1" value rc
    value=$(read_amount "New target amount")
    rc=$?
    if [ "$rc" -eq 2 ]; then
        echo "Cancelled."
        return
    elif [ "$rc" -ne 0 ]; then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    goal_parse "${GOALS[$index]}"
    G_TARGET="$value"
    G_UPDATED=$(now_iso)
    GOALS[$index]=$(goal_build)
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Target amount is now %s.\n' "$(money "$G_TARGET")"
    else
        echo "! Could not save data.dat."
    fi
}

set_goal_monthly() { # index
    local index="$1" value rc
    value=$(read_amount "Monthly savings amount")
    rc=$?
    if [ "$rc" -eq 2 ]; then
        echo "Cancelled."
        return
    elif [ "$rc" -ne 0 ]; then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    if awk -v v="$value" 'BEGIN{exit !(v <= 0)}'; then
        echo "! Monthly savings must be greater than zero."
        return
    fi
    goal_parse "${GOALS[$index]}"
    G_MONTHLY="$value"
    G_UPDATED=$(now_iso)
    GOALS[$index]=$(goal_build)
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Monthly savings is now %s.\n' "$(money "$G_MONTHLY")"
    else
        echo "! Could not save data.dat."
    fi
}

set_goal_time() { # index
    local index="$1" value rc
    goal_parse "${GOALS[$index]}"
    value=$(read_time "$G_TIME")
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "! Please use a valid 24-hour time, for example 09:30."
        return
    fi
    G_TIME="$value"
    G_UPDATED=$(now_iso)
    GOALS[$index]=$(goal_build)
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Target time is now %s.\n' "$G_TIME"
    else
        echo "! Could not save data.dat."
    fi
}

rename_goal() { # index
    local index="$1" name
    read -r -p "New goal name: " name || return
    if [ -z "${name// /}" ]; then
        echo "Cancelled."
        return
    fi
    goal_parse "${GOALS[$index]}"
    G_NAME=$(sanitize_name "$name")
    G_UPDATED=$(now_iso)
    GOALS[$index]=$(goal_build)
    if save_data "$CURRENT_PASSWORD"; then
        printf "Saved. Goal is now called '%s'.\n" "$G_NAME"
    else
        echo "! Could not save data.dat."
    fi
}

delete_goal() { # index -> returns 0 when deleted
    local index="$1" answer
    goal_parse "${GOALS[$index]}"
    read -r -p "Remove goal '$G_NAME'? [y/N]: " answer || return 1
    case "$answer" in
        y|Y|yes|YES)
            GOALS=("${GOALS[@]:0:$index}" "${GOALS[@]:$(( index + 1 ))}")
            save_data "$CURRENT_PASSWORD" >/dev/null 2>&1 || true
            echo "Goal removed."
            return 0
            ;;
        *)
            echo "Cancelled."
            return 1
            ;;
    esac
}

new_goal() {
    local name target monthly target_time
    echo
    echo "New goal"
    read -r -p "Goal name: " name || return
    if [ -z "${name// /}" ]; then
        name="Goal $(( ${#GOALS[@]} + 1 ))"
    else
        name=$(sanitize_name "$name")
    fi

    if ! target=$(read_optional_amount "Target amount"); then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    if ! monthly=$(read_optional_amount "Monthly savings"); then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    if ! target_time=$(read_time "00:00"); then
        echo "! Please use a valid 24-hour time, for example 09:30."
        return
    fi

    G_ID=$(gen_id)
    G_NAME="$name"
    G_TARGET="$target"
    G_MONTHLY="$monthly"
    G_TIME="$target_time"
    G_CREATED=$(now_iso)
    G_UPDATED="$G_CREATED"
    GOALS+=("$(goal_build)")

    if save_data "$CURRENT_PASSWORD"; then
        printf "Saved new goal '%s'.\n" "$G_NAME"
    else
        echo "! Could not save data.dat."
    fi
}

pick_goal_index() { # prompt -> echoes index, empty on cancel
    local prompt="$1" choice i
    if [ "${#GOALS[@]}" -eq 0 ]; then
        echo "! No goals yet. Add one first." >&2
        return 1
    fi
    if [ "${#GOALS[@]}" -eq 1 ]; then
        printf '0'
        return 0
    fi
    echo >&2
    for (( i = 0; i < ${#GOALS[@]}; i++ )); do
        goal_parse "${GOALS[$i]}"
        printf '  %d) %s  [%s]\n' "$(( i + 1 ))" "$G_NAME" "$(goal_status "${GOALS[$i]}")" >&2
    done
    read -r -p "$prompt" choice || return 1
    if [[ ! "$choice" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    choice=$(( choice - 1 ))
    if [ "$choice" -lt 0 ] || [ "$choice" -ge "${#GOALS[@]}" ]; then
        echo "! Unknown goal." >&2
        return 1
    fi
    printf '%s' "$choice"
}

# --------------------------------------------------------------------------- #
# data display / password
# --------------------------------------------------------------------------- #

show_data() {
    echo
    if [ "${#GOALS[@]}" -eq 0 ]; then
        echo "No goals saved yet."
    fi
    local i
    for (( i = 0; i < ${#GOALS[@]}; i++ )); do
        goal_parse "${GOALS[$i]}"
        printf '%d) %s\n' "$(( i + 1 ))" "$G_NAME"
        printf '   Target:   %s\n' "$(money "$G_TARGET")"
        printf '   Monthly:  %s\n' "$(money "$G_MONTHLY")"
        printf '   Time:     %s\n' "$G_TIME"
        printf '   Created:  %s\n' "$G_CREATED"
        printf '   Updated:  %s\n' "$G_UPDATED"
        printf '   Status:   %s\n' "$(goal_status "${GOALS[$i]}")"
    done
    echo
    printf 'Currency:      %s\n' "$CURRENCY"
    printf 'Data file:     %s\n' "$DATA_FILE"
    printf 'Password file: %s\n' "$PASSWORD_FILE"
}

change_password() {
    local new1 new2
    echo
    echo "Change password. The saved data will be re-encrypted with the new one."
    read -r -s -p "New password: " new1 || return
    echo
    if [ -z "$new1" ]; then
        echo "! Password must not be empty. Nothing changed."
        return
    fi
    read -r -s -p "Repeat new password: " new2 || return
    echo
    if [ "$new1" != "$new2" ]; then
        echo "! Passwords do not match. Nothing changed."
        return
    fi

    if ! save_data "$new1"; then
        echo "! Could not re-encrypt data.dat. Nothing changed."
        return
    fi
    if write_password_file "$new1"; then
        CURRENT_PASSWORD="$new1"
        echo "Password changed successfully."
    else
        echo "! Could not update password.txt. Restoring the old encryption."
        save_data "$CURRENT_PASSWORD"
    fi
}

# --------------------------------------------------------------------------- #
# menus
# --------------------------------------------------------------------------- #

print_goal_list() {
    if [ "${#GOALS[@]}" -eq 0 ]; then
        echo "  No goals yet. Press N to add your first goal."
        return
    fi
    local i name
    for (( i = 0; i < ${#GOALS[@]}; i++ )); do
        goal_parse "${GOALS[$i]}"
        name="$G_NAME"
        [ "${#name}" -gt 18 ] && name="${name:0:17}…"
        printf '  %d) %-18s %10s / %10s pm\n' \
            "$(( i + 1 ))" "$name" "$(money "$G_TARGET")" "$(money "$G_MONTHLY")"
        printf '       -> %s   [C%d countdown]\n' "$(goal_status "${GOALS[$i]}")" "$(( i + 1 ))"
    done
}

print_menu() {
    clear_screen
    printf '==========================================================\n'
    printf '  Savings Calculator  (Bash)\n'
    printf '==========================================================\n'
    print_goal_list
    printf -- '----------------------------------------------------------\n'
    printf '  N) New goal\n'
    printf '  C) Countdown a goal    (or C1, C2, ... for a specific goal)\n'
    printf '  D) Remove a goal\n'
    printf '  P) Change password\n'
    printf '  S) Show saved data\n'
    printf '  0) Lock and exit\n'
    printf '==========================================================\n'
}

goal_menu() { # index
    local index="$1" choice
    while true; do
        clear_screen
        goal_parse "${GOALS[$index]}"
        printf '====================================================\n'
        printf '  Goal: %s\n' "$G_NAME"
        printf '====================================================\n'
        printf '  Target:   %s\n' "$(money "$G_TARGET")"
        printf '  Monthly:  %s\n' "$(money "$G_MONTHLY")"
        printf '  Time:     %s\n' "$G_TIME"
        if ! calc_values "$G_TARGET" "$G_MONTHLY" "$G_TIME" "$G_CREATED"; then
            printf '  Status:   %s\n' "$C_ERROR"
        elif [ "$C_REACHED" -eq 1 ]; then
            printf '  Status:   target reached\n'
        else
            printf '  Expected: %s at %s\n' "$C_TARGET_DISPLAY" "$C_TIME"
        fi
        printf -- '----------------------------------------------------\n'
        printf '  1) Change target amount\n'
        printf '  2) Change monthly savings\n'
        printf '  3) Change target time\n'
        printf '  4) Start countdown  <<<\n'
        printf '  5) Rename goal\n'
        printf '  6) Remove goal\n'
        printf '  0) Back\n'
        printf '====================================================\n'
        read -r -p "Choose an option: " choice || return

        case "$choice" in
            0|q|Q) return ;;
            1) set_goal_target "$index" ;;
            2) set_goal_monthly "$index" ;;
            3) set_goal_time "$index" ;;
            4) countdown "${GOALS[$index]}" ;;
            5) rename_goal "$index" ;;
            6)
                if delete_goal "$index"; then
                    return
                fi
                ;;
            *) echo "! Unknown option." ;;
        esac
        pause
    done
}

menu_loop() {
    local choice index
    while true; do
        print_menu
        read -r -p "Choose a goal number or option: " choice || {
            echo
            echo "Locked. Goodbye."
            return
        }

        case "$choice" in
            0|q|Q|exit|quit)
                save_data "$CURRENT_PASSWORD" >/dev/null 2>&1 || true
                echo "Locked. Goodbye."
                return
                ;;
            n|N) new_goal ;;
            c|C)
                if index=$(pick_goal_index "Countdown which goal number? "); then
                    [ -n "$index" ] && countdown "${GOALS[$index]}"
                fi
                ;;
            c[0-9]*|C[0-9]*)
                index=$(( 10#${choice:1} - 1 ))
                if [ "$index" -ge 0 ] && [ "$index" -lt "${#GOALS[@]}" ]; then
                    countdown "${GOALS[$index]}"
                else
                    echo "! Unknown goal."
                fi
                ;;
            d|D)
                if index=$(pick_goal_index "Remove which goal number? "); then
                    [ -n "$index" ] && delete_goal "$index"
                fi
                ;;
            p|P) change_password ;;
            s|S) show_data ;;
            *)
                if [[ "$choice" =~ ^[0-9]+$ ]]; then
                    index=$(( choice - 1 ))
                    if [ "$index" -ge 0 ] && [ "$index" -lt "${#GOALS[@]}" ]; then
                        goal_menu "$index"
                    else
                        echo "! Unknown goal."
                    fi
                else
                    echo "! Unknown option."
                fi
                ;;
        esac
        pause
    done
}

# --------------------------------------------------------------------------- #
# unlocking
# --------------------------------------------------------------------------- #

unlock() {
    local stored attempt password remaining

    if [ ! -f "$PASSWORD_FILE" ] && [ ! -f "$DATA_FILE" ]; then
        if ! write_password_file "$DEFAULT_PASSWORD"; then
            echo "! Could not create password.txt."
            return 1
        fi
        GOALS=()
        DATA_UPDATED=""
        if ! save_data "$DEFAULT_PASSWORD"; then
            echo "! Could not create data.dat."
            return 1
        fi
        CURRENT_PASSWORD="$DEFAULT_PASSWORD"
        echo "First run: created data.dat, password.txt and settings.json."
        echo "The default password is '$DEFAULT_PASSWORD'."
        echo "Change it with menu option P."
        return 0
    fi

    if [ -f "$DATA_FILE" ] && [ ! -f "$PASSWORD_FILE" ]; then
        echo "password.txt is missing. Enter the password used for data.dat to rebuild it."
        for attempt in 1 2 3; do
            read -r -s -p "Password: " password || return 1
            echo
            if load_data "$password"; then
                write_password_file "$password"
                CURRENT_PASSWORD="$password"
                echo "Recovered password.txt."
                return 0
            fi
            echo "! Could not decrypt data.dat."
        done
        return 1
    fi

    stored=$(read_password_hash) || {
        echo "! password.txt is not in a supported format."
        return 1
    }

    for attempt in 1 2 3; do
        read -r -s -p "Password: " password || return 1
        echo
        if verify_password "$password"; then
            if load_data "$password"; then
                CURRENT_PASSWORD="$password"
                return 0
            fi
            echo "! Password matched but data.dat could not be decrypted."
        else
            remaining=$(( 3 - attempt ))
            if [ "$remaining" -gt 0 ]; then
                echo "! Wrong password. $remaining attempt(s) left."
            fi
        fi
    done
    echo "! Too many wrong password attempts."
    return 1
}

main() {
    if ! command -v "$OPENSSL" >/dev/null 2>&1 && [ ! -x "$OPENSSL" ]; then
        echo "! openssl is required but was not found."
        return 1
    fi
    if ! command -v date >/dev/null 2>&1; then
        echo "! date is required but was not found."
        return 1
    fi

    load_settings
    unlock || return 1
    menu_loop
}

main "$@"
exit $?
