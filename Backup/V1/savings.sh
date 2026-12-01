#!/usr/bin/env bash
#
# Savings Calculator (Bash)
#
# Data layout (shared with savings.py):
#   data.dat      base64(AES-256-CBC(password, JSON))   - secret amounts/time
#   password.txt  salted SHA-512 crypt hash (base64)   - password verifier
#   settings.json non-secret preferences / last save
#
# Requires: bash, openssl, GNU date (standard on Linux).

set -uo pipefail

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DATA_FILE="$BASE_DIR/data.dat"
PASSWORD_FILE="$BASE_DIR/password.txt"
SETTINGS_FILE="$BASE_DIR/settings.json"

OPENSSL="${OPENSSL:-openssl}"
DEFAULT_PASSWORD="savings"
KDF_ITERATIONS=100000
HASH_ALGO="sha512crypt"

export LC_NUMERIC=C

CURRENCY="£"
TARGET_AMOUNT="0.00"
MONTHLY_AMOUNT="0.00"
TARGET_TIME="00:00"
DATA_UPDATED=""
CURRENT_PASSWORD=""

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
    local value="$1"
    printf '%s%.2f' "$CURRENCY" "$value"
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
# password hashing + verification (SHA-512 crypt, base64 on disk)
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
# encryption (AES-256-CBC + PBKDF2 + salt, base64 on disk)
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

save_data() { # password
    local password="$1"
    local now plain enc encoded tmp_plain tmp_enc
    now=$(now_iso)
    TARGET_AMOUNT=$(printf '%.2f' "$TARGET_AMOUNT")
    MONTHLY_AMOUNT=$(printf '%.2f' "$MONTHLY_AMOUNT")

    tmp_plain=$(mktemp) || return 1
    tmp_enc=$(mktemp) || { rm -f "$tmp_plain"; return 1; }

    printf '{"target_amount":%s,"monthly_amount":%s,"target_time":"%s","updated":"%s"}' \
        "$TARGET_AMOUNT" "$MONTHLY_AMOUNT" "$TARGET_TIME" "$now" > "$tmp_plain"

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
        TARGET_AMOUNT="0.00"
        MONTHLY_AMOUNT="0.00"
        TARGET_TIME="00:00"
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

    TARGET_AMOUNT=$(sed -n 's/.*"target_amount"[[:space:]]*:[[:space:]]*\([0-9.][0-9.]*\).*/\1/p' "$tmp_plain" | head -n 1)
    MONTHLY_AMOUNT=$(sed -n 's/.*"monthly_amount"[[:space:]]*:[[:space:]]*\([0-9.][0-9.]*\).*/\1/p' "$tmp_plain" | head -n 1)
    TARGET_TIME=$(sed -n 's/.*"target_time"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_plain" | head -n 1)
    DATA_UPDATED=$(sed -n 's/.*"updated"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_plain" | head -n 1)

    rm -f "$tmp_plain" "$tmp_enc"

    [ -n "$TARGET_AMOUNT" ] || return 1
    TARGET_AMOUNT=$(printf '%.2f' "$TARGET_AMOUNT")
    MONTHLY_AMOUNT=$(printf '%.2f' "${MONTHLY_AMOUNT:-0}")
    TARGET_TIME="${TARGET_TIME:-00:00}"
    return 0
}

# --------------------------------------------------------------------------- #
# inputs
# --------------------------------------------------------------------------- #

read_amount() { # prompt -> prints normalized amount; 0 ok, 2 cancelled, 1 invalid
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

read_time() { # prompt -> normalized HH:MM; blank = 00:00
    local raw hour minute
    read -r -p "Target time HH:MM (blank = 00:00) [${TARGET_TIME}]: " raw || return 1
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

show_calculation() {
    local exact full frac deposits final today base dim remaining target_iso dep_iso target_display dep_display
    local deposit_word month_word

    if awk -v t="$TARGET_AMOUNT" 'BEGIN{exit !(t<=0)}'; then
        echo
        echo "Target already reached (target amount is zero or unset)."
        printf 'Target date: %s at %s\n' "$(date +%d/%m/%Y)" "$TARGET_TIME"
        return
    fi

    if awk -v m="$MONTHLY_AMOUNT" 'BEGIN{exit !(m<=0)}'; then
        echo
        echo "! Set a monthly savings amount greater than zero first."
        return
    fi

    read -r exact full frac deposits final < <(awk \
        -v t="$TARGET_AMOUNT" -v m="$MONTHLY_AMOUNT" 'BEGIN{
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

    today=$(date +%Y-%m-%d)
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
    target_display=$(date -d "$target_iso" +%d/%m/%Y)
    dep_display=$(date -d "$dep_iso" +%d/%m/%Y)

    deposit_word="months"
    [ "$deposits" -eq 1 ] && deposit_word="month"

    echo
    printf 'Target amount:        %s\n' "$(money "$TARGET_AMOUNT")"
    printf 'Monthly savings:      %s\n' "$(money "$MONTHLY_AMOUNT")"
    echo
    printf 'Exact time:           %.2f months\n' "$exact"
    printf 'Rounded up:           %d %s\n' "$deposits" "$deposit_word"

    month_word="months"
    [ "$full" -eq 1 ] && month_word="month"
    if [ "$remaining" -gt 0 ] && [ "$full" -eq 0 ]; then
        printf 'Breakdown:            %d days (days rounded up)\n' "$remaining"
    elif [ "$remaining" -gt 0 ]; then
        printf 'Breakdown:            %d %s and %d days (days rounded up)\n' "$full" "$month_word" "$remaining"
    else
        printf 'Breakdown:            %d %s\n' "$full" "$month_word"
    fi

    printf 'Monthly deposits:     %d (final payment %s)\n' "$deposits" "$(money "$final")"
    echo
    printf 'Expected date:        %s at %s\n' "$target_display" "$TARGET_TIME"
    printf 'After final deposit:  %s at %s\n' "$dep_display" "$TARGET_TIME"
}

# --------------------------------------------------------------------------- #
# data display / setters
# --------------------------------------------------------------------------- #

show_data() {
    echo
    printf 'Target amount:   %s\n' "$(money "$TARGET_AMOUNT")"
    printf 'Monthly savings: %s\n' "$(money "$MONTHLY_AMOUNT")"
    printf 'Target time:     %s\n' "$TARGET_TIME"
    printf 'Last saved:      %s\n' "${DATA_UPDATED:-(never)}"
    printf 'Currency:        %s\n' "$CURRENCY"
    printf 'Data file:       %s\n' "$DATA_FILE"
    printf 'Password file:   %s\n' "$PASSWORD_FILE"
}

set_target() {
    local value rc
    value=$(read_amount "New target amount")
    rc=$?
    if [ "$rc" -eq 2 ]; then
        echo "Cancelled."
        return
    elif [ "$rc" -ne 0 ]; then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    TARGET_AMOUNT="$value"
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Target amount is now %s.\n' "$(money "$TARGET_AMOUNT")"
    else
        echo "! Could not save data.dat."
    fi
}

set_monthly() {
    local value rc
    value=$(read_amount "Monthly savings amount")
    rc=$?
    if [ "$rc" -eq 2 ]; then
        echo "Cancelled."
        return
    elif [ "$rc" -ne 0 ]; then
        echo "! Please enter a valid non-negative amount."
        return
    fi
    if awk -v v="$value" 'BEGIN{exit !(v<=0)}'; then
        echo "! Monthly savings must be greater than zero."
        return
    fi
    MONTHLY_AMOUNT="$value"
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Monthly savings is now %s.\n' "$(money "$MONTHLY_AMOUNT")"
    else
        echo "! Could not save data.dat."
    fi
}

set_target_time() {
    local value rc
    value=$(read_time)
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "! Please use a valid 24-hour time, for example 09:30."
        return
    fi
    TARGET_TIME="$value"
    if save_data "$CURRENT_PASSWORD"; then
        printf 'Saved. Target time is now %s.\n' "$TARGET_TIME"
    else
        echo "! Could not save data.dat."
    fi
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
# unlocking
# --------------------------------------------------------------------------- #

unlock() {
    local stored attempt password remaining

    if [ ! -f "$PASSWORD_FILE" ] && [ ! -f "$DATA_FILE" ]; then
        if ! write_password_file "$DEFAULT_PASSWORD"; then
            echo "! Could not create password.txt."
            return 1
        fi
        TARGET_AMOUNT="0.00"
        MONTHLY_AMOUNT="0.00"
        TARGET_TIME="00:00"
        DATA_UPDATED=""
        if ! save_data "$DEFAULT_PASSWORD"; then
            echo "! Could not create data.dat."
            return 1
        fi
        CURRENT_PASSWORD="$DEFAULT_PASSWORD"
        echo "First run: created data.dat, password.txt and settings.json."
        echo "The default password is '$DEFAULT_PASSWORD'."
        echo "Change it with menu option 5."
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
            remaining=$((3 - attempt))
            if [ "$remaining" -gt 0 ]; then
                echo "! Wrong password. $remaining attempt(s) left."
            fi
        fi
    done
    echo "! Too many wrong password attempts."
    return 1
}

# --------------------------------------------------------------------------- #
# menu
# --------------------------------------------------------------------------- #

print_menu() {
    clear_screen
    printf '==============================================\n'
    printf '  Savings Calculator  (Bash)\n'
    printf '==============================================\n'
    printf '  Target:  %s\n' "$(money "$TARGET_AMOUNT")"
    printf '  Monthly: %s\n' "$(money "$MONTHLY_AMOUNT")"
    printf '  Time:    %s\n' "$TARGET_TIME"
    printf -- '----------------------------------------------\n'
    printf '  1) Set target amount\n'
    printf '  2) Set monthly savings amount\n'
    printf '  3) Calculate time to target\n'
    printf '  4) Add / change target time\n'
    printf '  5) Change password\n'
    printf '  6) Show current data\n'
    printf '  0) Lock and exit\n'
    printf '==============================================\n'
}

menu_loop() {
    local choice
    while true; do
        print_menu
        read -r -p "Choose an option: " choice || { echo; echo "Locked. Goodbye."; return; }
        case "$choice" in
            0|q|Q|exit|quit)
                save_data "$CURRENT_PASSWORD" >/dev/null 2>&1 || true
                echo "Locked. Goodbye."
                return
                ;;
            1) set_target ;;
            2) set_monthly ;;
            3) show_calculation ;;
            4) set_target_time ;;
            5) change_password ;;
            6) show_data ;;
            *) echo "! Unknown option." ;;
        esac
        pause
    done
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
