#!/usr/bin/env python3
"""Savings Calculator (Python 3).

Keeps the target amount, monthly savings and target time in an AES-256-CBC
encrypted file (data.dat, base64 encoded). The password verifier is a salted
SHA-512 crypt hash stored in password.txt. Non-secret preferences live in
settings.json.

The Bash version (savings.sh) uses the exact same file formats, so either
script can read the same saved session.
"""

from __future__ import annotations

import base64
import calendar
import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta
from getpass import getpass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data.dat"
PASSWORD_FILE = BASE_DIR / "password.txt"
SETTINGS_FILE = BASE_DIR / "settings.json"

OPENSSL = shutil.which("openssl") or "openssl"
DEFAULT_PASSWORD = "savings"
KDF_ITERATIONS = 100000
HASH_ALGO = "sha512crypt"

DEFAULT_SETTINGS = {
    "version": 1,
    "currency": "£",
    "default_target_time": "00:00",
    "last_saved": "",
}

DEFAULT_DATA = {
    "target_amount": 0.0,
    "monthly_amount": 0.0,
    "target_time": "00:00",
    "updated": "",
}

SETTINGS = dict(DEFAULT_SETTINGS)
CURRENCY = DEFAULT_SETTINGS["currency"]


class AppError(Exception):
    """Expected, user-friendly error."""


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #

def clear_screen() -> None:
    if sys.stdout.isatty():
        os.system("clear" if os.name != "nt" else "cls")


def pause() -> None:
    try:
        input("\nPress Enter to continue...")
    except (EOFError, KeyboardInterrupt):
        pass


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def money(value: float) -> str:
    return f"{CURRENCY}{value:,.2f}"


def chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# settings.json
# --------------------------------------------------------------------------- #

def load_settings() -> dict:
    global SETTINGS, CURRENCY
    settings = dict(DEFAULT_SETTINGS)
    if SETTINGS_FILE.exists():
        try:
            loaded = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                for key in DEFAULT_SETTINGS:
                    if key in loaded:
                        settings[key] = loaded[key]
        except (OSError, ValueError):
            pass
    SETTINGS = settings
    CURRENCY = str(settings.get("currency") or DEFAULT_SETTINGS["currency"])
    return settings


def save_settings() -> None:
    global SETTINGS
    SETTINGS["version"] = DEFAULT_SETTINGS["version"]
    SETTINGS["last_saved"] = now_iso()
    try:
        SETTINGS_FILE.write_text(
            json.dumps(SETTINGS, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise AppError(f"Could not write settings.json: {exc}") from exc


# --------------------------------------------------------------------------- #
# password hashing + verification
# --------------------------------------------------------------------------- #

def make_password_hash(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(8)
    result = subprocess.run(
        [OPENSSL, "passwd", "-6", "-salt", salt, "-stdin"],
        input=password.encode("utf-8"),
        capture_output=True,
    )
    if result.returncode != 0:
        raise AppError("Could not create a password hash (openssl passwd failed).")
    return result.stdout.decode("utf-8").strip()


def write_password_file(password: str) -> None:
    digest = make_password_hash(password)
    encoded = base64.b64encode(digest.encode("utf-8")).decode("ascii")
    PASSWORD_FILE.write_text(f"{HASH_ALGO}\n{encoded}\n", encoding="utf-8")
    chmod_private(PASSWORD_FILE)


def read_password_file() -> str:
    try:
        lines = PASSWORD_FILE.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AppError(f"Could not read password.txt: {exc}") from exc
    if len(lines) < 2 or lines[0].strip() != HASH_ALGO:
        raise AppError("password.txt is not in a supported format.")
    try:
        return base64.b64decode(lines[1].strip(), validate=True).decode("utf-8").strip()
    except (ValueError, UnicodeDecodeError) as exc:
        raise AppError("password.txt contains invalid base64 data.") from exc


def verify_password(password: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) < 4 or parts[1] != "6":
        return False
    salt = parts[2]
    try:
        candidate = make_password_hash(password, salt)
    except AppError:
        return False
    return secrets.compare_digest(candidate, stored_hash)


# --------------------------------------------------------------------------- #
# encryption (openssl AES-256-CBC + PBKDF2, base64 on disk)
# --------------------------------------------------------------------------- #

def _openssl(args: list[str], password: str) -> subprocess.CompletedProcess:
    if not password:
        raise AppError("Password must not be empty.")
    if "\n" in password or "\r" in password:
        raise AppError("Password must not contain line breaks.")
    return subprocess.run(
        [OPENSSL, "enc", *args, "-pass", "stdin"],
        input=(password + "\n").encode("utf-8"),
        capture_output=True,
    )


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="savings-") as tmp:
        src = Path(tmp) / "plain"
        dst = Path(tmp) / "cipher"
        src.write_bytes(plaintext)
        result = _openssl(
            [
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter", str(KDF_ITERATIONS),
                "-md", "sha256",
                "-salt",
                "-in", str(src),
                "-out", str(dst),
            ],
            password,
        )
        if result.returncode != 0:
            raise AppError(
                "Encryption failed: " + result.stderr.decode("utf-8", "replace").strip()
            )
        return dst.read_bytes()


def decrypt_bytes(ciphertext: bytes, password: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="savings-") as tmp:
        src = Path(tmp) / "cipher"
        dst = Path(tmp) / "plain"
        src.write_bytes(ciphertext)
        result = _openssl(
            [
                "-d",
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter", str(KDF_ITERATIONS),
                "-md", "sha256",
                "-in", str(src),
                "-out", str(dst),
            ],
            password,
        )
        if result.returncode != 0:
            raise AppError("Could not decrypt data.dat (wrong password or corrupted file).")
        return dst.read_bytes()


def load_data(password: str) -> dict:
    if not DATA_FILE.exists():
        return dict(DEFAULT_DATA)
    try:
        raw = DATA_FILE.read_text(encoding="utf-8").strip()
        ciphertext = base64.b64decode(raw, validate=True)
    except (OSError, ValueError) as exc:
        raise AppError("data.dat is not valid base64 data.") from exc
    plaintext = decrypt_bytes(ciphertext, password)
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AppError("data.dat decrypted but does not contain valid JSON.") from exc
    if not isinstance(data, dict):
        raise AppError("data.dat has an unexpected structure.")
    merged = dict(DEFAULT_DATA)
    merged.update({k: data.get(k, DEFAULT_DATA[k]) for k in DEFAULT_DATA})
    return merged


def save_data(data: dict, password: str) -> None:
    data = dict(data)
    data["updated"] = now_iso()
    plaintext = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = encrypt_bytes(plaintext, password)
    encoded = base64.b64encode(ciphertext).decode("ascii")
    try:
        DATA_FILE.write_text(encoded + "\n", encoding="utf-8")
    except OSError as exc:
        raise AppError(f"Could not write data.dat: {exc}") from exc
    chmod_private(DATA_FILE)
    save_settings()


# --------------------------------------------------------------------------- #
# input helpers
# --------------------------------------------------------------------------- #

def parse_amount(text: str) -> float | None:
    cleaned = (
        text.replace(CURRENCY, "")
        .replace("£", "")
        .replace("$", "")
        .replace(",", "")
        .replace(" ", "")
        .strip()
    )
    if not cleaned:
        return None
    try:
        value = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return round(value, 2)


def parse_time(text: str) -> str | None:
    text = text.strip()
    if text == "":
        return "00:00"
    if ":" not in text:
        return None
    hh, _, mm = text.partition(":")
    try:
        hour = int(hh)
        minute = int(mm)
    except ValueError:
        return None
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return None
    return f"{hour:02d}:{minute:02d}"


# --------------------------------------------------------------------------- #
# calculation
# --------------------------------------------------------------------------- #

def add_months(start: date, months: int) -> date:
    total = start.month - 1 + months
    year = start.year + total // 12
    month = total % 12 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def calculate(data: dict) -> dict:
    target = float(data.get("target_amount") or 0)
    monthly = float(data.get("monthly_amount") or 0)
    target_time = str(data.get("target_time") or "00:00")
    today = date.today()

    if target <= 0:
        return {
            "reached": True,
            "today": today,
            "target_time": target_time,
            "target": target,
            "monthly": monthly,
        }
    if monthly <= 0:
        return {"error": "Set a monthly savings amount greater than zero first."}

    exact = target / monthly
    full_months = int(math.floor(exact + 1e-9))
    fraction = exact - full_months
    if fraction < 1e-9:
        fraction = 0.0
    deposits = max(1, int(math.ceil(exact - 1e-9)))
    final_payment = target - (deposits - 1) * monthly
    if final_payment < 0:
        final_payment = 0.0

    base = add_months(today, full_months)
    days_in_base_month = calendar.monthrange(base.year, base.month)[1]
    remaining_days = 0 if fraction <= 0 else int(math.ceil(fraction * days_in_base_month - 1e-9))

    target_date = base + timedelta(days=remaining_days)
    final_deposit_date = add_months(today, deposits)

    return {
        "reached": False,
        "target": target,
        "monthly": monthly,
        "target_time": target_time,
        "exact_months": exact,
        "rounded_months": deposits,
        "full_months": full_months,
        "remaining_days": remaining_days,
        "deposits": deposits,
        "final_payment": final_payment,
        "target_date": target_date,
        "final_deposit_date": final_deposit_date,
        "today": today,
    }


def show_calculation(data: dict) -> None:
    result = calculate(data)
    print()
    if result.get("error"):
        print(f"! {result['error']}")
        return
    if result["reached"]:
        print("Target already reached (target is zero or unset).")
        print(
            f"Target date: {result['today']:%d/%m/%Y} at {result['target_time']}"
        )
        return

    exact = result["exact_months"]
    full = result["full_months"]
    days = result["remaining_days"]
    deposit_str = "month" if result["deposits"] == 1 else "months"

    print(f"Target amount:        {money(result['target'])}")
    print(f"Monthly savings:      {money(result['monthly'])}")
    print()
    print(f"Exact time:           {exact:.2f} months")
    print(f"Rounded up:           {result['deposits']} {deposit_str}")
    if days > 0 and full == 0:
        print(f"Breakdown:            {days} days (days rounded up)")
    elif days > 0:
        month_word = "month" if full == 1 else "months"
        print(f"Breakdown:            {full} {month_word} and {days} days (days rounded up)")
    else:
        month_word = "month" if full == 1 else "months"
        print(f"Breakdown:            {full} {month_word}")
    print(
        f"Monthly deposits:     {result['deposits']} "
        f"(final payment {money(result['final_payment'])})"
    )
    print()
    print(
        f"Expected date:        {result['target_date']:%d/%m/%Y} at {result['target_time']}"
    )
    print(
        f"After final deposit:  {result['final_deposit_date']:%d/%m/%Y} at {result['target_time']}"
    )


# --------------------------------------------------------------------------- #
# data display / setters
# --------------------------------------------------------------------------- #

def show_data(data: dict) -> None:
    print()
    print(f"Target amount:   {money(float(data.get('target_amount') or 0))}")
    print(f"Monthly savings: {money(float(data.get('monthly_amount') or 0))}")
    print(f"Target time:     {data.get('target_time') or '00:00'}")
    print(f"Last saved:      {data.get('updated') or '(never)'}")
    print(f"Currency:        {CURRENCY}")
    print(f"Data file:       {DATA_FILE}")
    print(f"Password file:   {PASSWORD_FILE}")


def set_target(data: dict, password: str) -> None:
    text = input(f"New target amount ({CURRENCY}): ").strip()
    if text == "":
        print("Cancelled.")
        return
    value = parse_amount(text)
    if value is None:
        print("! Please enter a valid non-negative amount.")
        return
    data["target_amount"] = value
    save_data(data, password)
    print(f"Saved. Target amount is now {money(value)}.")


def set_monthly(data: dict, password: str) -> None:
    text = input(f"Monthly savings amount ({CURRENCY}): ").strip()
    if text == "":
        print("Cancelled.")
        return
    value = parse_amount(text)
    if value is None:
        print("! Please enter a valid non-negative amount.")
        return
    if value == 0:
        print("! Monthly savings must be greater than zero.")
        return
    data["monthly_amount"] = value
    save_data(data, password)
    print(f"Saved. Monthly savings is now {money(value)}.")


def set_target_time(data: dict, password: str) -> None:
    current = data.get("target_time") or "00:00"
    text = input(f"Target time HH:MM (blank = 00:00) [{current}]: ").strip()
    if text == "":
        value = "00:00"
    else:
        value = parse_time(text)
        if value is None:
            print("! Please use a valid 24-hour time, for example 09:30.")
            return
    data["target_time"] = value
    save_data(data, password)
    print(f"Saved. Target time is now {value}.")


def change_password(data: dict, old_password: str) -> str:
    print("\nChange password. The saved data will be re-encrypted with the new one.")
    new1 = getpass("New password: ")
    if not new1:
        print("! Password must not be empty. Nothing changed.")
        return old_password
    if "\n" in new1 or "\r" in new1:
        print("! Password must not contain line breaks. Nothing changed.")
        return old_password
    new2 = getpass("Repeat new password: ")
    if new1 != new2:
        print("! Passwords do not match. Nothing changed.")
        return old_password

    try:
        # Re-encrypt the current data with the new password, then update the hash.
        save_data(data, new1)
        write_password_file(new1)
    except AppError as exc:
        print(f"! {exc}")
        print("  Restoring the old encryption.")
        try:
            save_data(data, old_password)
        except AppError:
            pass
        return old_password

    print("Password changed successfully.")
    return new1


# --------------------------------------------------------------------------- #
# unlocking
# --------------------------------------------------------------------------- #

def unlock() -> tuple[dict, str]:
    if not PASSWORD_FILE.exists() and not DATA_FILE.exists():
        write_password_file(DEFAULT_PASSWORD)
        data = dict(DEFAULT_DATA)
        save_data(data, DEFAULT_PASSWORD)
        print("First run: created data.dat, password.txt and settings.json.")
        print(f"The default password is '{DEFAULT_PASSWORD}'.")
        print("Change it with menu option 5.")
        return data, DEFAULT_PASSWORD

    # Data but no password file: let the user recover by trying the password.
    if DATA_FILE.exists() and not PASSWORD_FILE.exists():
        print("password.txt is missing. Enter the password used for data.dat to rebuild it.")
        for attempt in range(3):
            password = getpass("Password: ")
            try:
                data = load_data(password)
            except AppError as exc:
                print(f"! {exc}")
                continue
            write_password_file(password)
            print("Recovered password.txt.")
            return data, password
        raise AppError("Could not recover the password file. Data was left untouched.")

    stored = read_password_file()
    for attempt in range(3):
        password = getpass("Password: ")
        if verify_password(password, stored):
            data = load_data(password)
            return data, password
        remaining = 2 - attempt
        if remaining > 0:
            print(f"! Wrong password. {remaining} attempt(s) left.")
    raise AppError("Too many wrong password attempts.")


# --------------------------------------------------------------------------- #
# menu
# --------------------------------------------------------------------------- #

BANNER = "Savings Calculator"

MENU_LINES = [
    "1) Set target amount",
    "2) Set monthly savings amount",
    "3) Calculate time to target",
    "4) Add / change target time",
    "5) Change password",
    "6) Show current data",
    "0) Lock and exit",
]


def print_menu(data: dict) -> None:
    clear_screen()
    print("=" * 46)
    print(f"  {BANNER}  (Python)")
    print("=" * 46)
    print(f"  Target:  {money(float(data.get('target_amount') or 0))}")
    print(f"  Monthly: {money(float(data.get('monthly_amount') or 0))}")
    print(f"  Time:    {data.get('target_time') or '00:00'}")
    print("-" * 46)
    for line in MENU_LINES:
        print(f"  {line}")
    print("=" * 46)


def menu_loop(data: dict, password: str) -> None:
    while True:
        print_menu(data)
        choice = input("Choose an option: ").strip()
        if choice in ("0", "q", "Q", "exit", "quit"):
            try:
                save_data(data, password)
            except AppError as exc:
                print(f"! {exc}")
            print("Locked. Goodbye.")
            return
        if choice == "1":
            set_target(data, password)
        elif choice == "2":
            set_monthly(data, password)
        elif choice == "3":
            show_calculation(data)
        elif choice == "4":
            set_target_time(data, password)
        elif choice == "5":
            password = change_password(data, password)
        elif choice == "6":
            show_data(data)
        else:
            print("! Unknown option.")
        pause()


def main() -> int:
    load_settings()
    if not shutil.which("openssl") and not Path(OPENSSL).exists():
        print("! openssl is required but was not found.")
        return 1

    try:
        data, password = unlock()
        menu_loop(data, password)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except AppError as exc:
        print(f"! {exc}")
        return 1
    except EOFError:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
