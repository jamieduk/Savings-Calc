#!/usr/bin/env python3
"""Savings Calculator (Python 3).

Multiple savings goals, each with its own target, monthly amount, target time
and a full-screen dark countdown.

Data layout (shared with savings.sh):
    data.dat      base64(AES-256-CBC(password, goals record))
    password.txt  salted SHA-512 crypt hash, base64 encoded
    settings.json non-secret preferences

The goals record is a simple line format so both Python and Bash can read it:

    version=2
    goal=<id>|<name>|<target>|<monthly>|<time>|<created>|<updated>
    updated=<iso>

Older JSON data files (version 1) are migrated automatically.
"""

from __future__ import annotations

import base64
import calendar
import json
import math
import os
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
import tty
from datetime import date, datetime, time as dtime, timedelta
from getpass import getpass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data.dat"
PASSWORD_FILE = BASE_DIR / "password.txt"
SETTINGS_FILE = BASE_DIR / "settings.json"

OPENSSL = shutil.which("openssl") or "openssl"
DEFAULT_PASSWORD = "12345678"
KDF_ITERATIONS = 100000
HASH_ALGO = "sha512crypt"
DATA_VERSION = 2

DEFAULT_SETTINGS = {
    "version": 1,
    "currency": "£",
    "default_target_time": "00:00",
    "last_saved": "",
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


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def money(value: float) -> str:
    return f"{CURRENCY}{value:,.2f}"


def chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def center_text(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) >= width:
        return text
    left = (width - len(text)) // 2
    right = width - len(text) - left
    return (" " * left) + text + (" " * right)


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


# --------------------------------------------------------------------------- #
# goals data
# --------------------------------------------------------------------------- #

def sanitize_name(name: str) -> str:
    name = str(name).replace("|", "/").replace("\r", " ").replace("\n", " ")
    name = " ".join(name.split()).strip()
    return name[:60]


def normalize_time(value: str | None) -> str:
    text = str(value or "").strip()
    if ":" not in text:
        return "00:00"
    hh, _, mm = text.partition(":")
    try:
        hour, minute = int(hh), int(mm)
    except ValueError:
        return "00:00"
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return "00:00"
    return f"{hour:02d}:{minute:02d}"


def make_goal(
    name: str,
    target: float = 0.0,
    monthly: float = 0.0,
    target_time: str = "00:00",
    created: str | None = None,
    goal_id: str | None = None,
) -> dict:
    stamp = now_iso()
    return {
        "id": goal_id or secrets.token_hex(4),
        "name": sanitize_name(name) or "My goal",
        "target_amount": round(float(target or 0), 2),
        "monthly_amount": round(float(monthly or 0), 2),
        "target_time": normalize_time(target_time),
        "created": created or stamp,
        "updated": stamp,
    }


def default_data() -> dict:
    return {"version": DATA_VERSION, "goals": [], "updated": ""}


def parse_plaintext(text: str) -> dict:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return migrate_json(stripped)

    data = default_data()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("goal="):
            parts = line[5:].split("|", 6)
            if len(parts) < 7:
                continue
            goal_id, name, target, monthly, target_time, created, updated = parts
            try:
                goal = make_goal(
                    name,
                    float(target or 0),
                    float(monthly or 0),
                    target_time,
                    created or None,
                    goal_id or None,
                )
            except ValueError:
                continue
            goal["updated"] = updated or goal["updated"]
            data["goals"].append(goal)
        elif line.startswith("updated="):
            data["updated"] = line[8:]
    return data


def migrate_json(text: str) -> dict:
    try:
        old = json.loads(text)
    except ValueError:
        return default_data()
    if not isinstance(old, dict):
        return default_data()

    data = default_data()
    target = float(old.get("target_amount") or 0)
    monthly = float(old.get("monthly_amount") or 0)
    target_time = normalize_time(old.get("target_time"))
    created = old.get("updated") or None

    if target > 0 or monthly > 0:
        data["goals"].append(
            make_goal("My goal", target, monthly, target_time, created)
        )
    data["updated"] = str(old.get("updated") or "")
    return data


def serialize_data(data: dict) -> str:
    lines = [f"version={DATA_VERSION}"]
    for goal in data.get("goals", []):
        record = "|".join(
            [
                str(goal.get("id", secrets.token_hex(4))),
                sanitize_name(goal.get("name", "My goal")) or "My goal",
                f"{float(goal.get('target_amount') or 0):.2f}",
                f"{float(goal.get('monthly_amount') or 0):.2f}",
                normalize_time(goal.get("target_time")),
                str(goal.get("created") or now_iso()),
                str(goal.get("updated") or now_iso()),
            ]
        )
        lines.append("goal=" + record)
    lines.append("updated=" + str(data.get("updated") or now_iso()))
    return "\n".join(lines) + "\n"


def load_data(password: str) -> dict:
    if not DATA_FILE.exists():
        return default_data()
    try:
        raw = DATA_FILE.read_text(encoding="utf-8").strip()
        ciphertext = base64.b64decode(raw, validate=True)
    except (OSError, ValueError) as exc:
        raise AppError("data.dat is not valid base64 data.") from exc
    plaintext = decrypt_bytes(ciphertext, password)
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AppError("data.dat decrypted but is not valid text.") from exc
    return parse_plaintext(text)


def save_data(data: dict, password: str) -> None:
    data["version"] = DATA_VERSION
    data["updated"] = now_iso()
    plaintext = serialize_data(data).encode("utf-8")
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


def ask_amount(prompt: str) -> tuple[bool, float | None]:
    """Returns (ok, value). Blank cancels."""
    text = input(prompt).strip()
    if text == "":
        return True, None
    value = parse_amount(text)
    if value is None:
        print("! Please enter a valid non-negative amount.")
        return False, None
    return True, value


def ask_time(current: str) -> tuple[bool, str | None]:
    text = input(f"Target time HH:MM (blank = 00:00) [{current}]: ").strip()
    if text == "":
        return True, "00:00"
    value = parse_time(text)
    if value is None:
        print("! Please use a valid 24-hour time, for example 09:30.")
        return False, None
    return True, value


# --------------------------------------------------------------------------- #
# calculation
# --------------------------------------------------------------------------- #

def add_months(start: date, months: int) -> date:
    total = start.month - 1 + months
    year = start.year + total // 12
    month = total % 12 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def calculate(goal: dict) -> dict:
    target = float(goal.get("target_amount") or 0)
    monthly = float(goal.get("monthly_amount") or 0)
    target_time = normalize_time(goal.get("target_time"))
    today = date.today()

    if target <= 0:
        return {
            "reached": True,
            "today": today,
            "target_time": target_time,
            "target": target,
            "monthly": monthly,
            "created_dt": parse_iso(goal.get("created")) or datetime.now(),
            "target_dt": None,
            "progress": 1.0,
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

    hour, minute = (int(part) for part in target_time.split(":"))
    target_dt = datetime.combine(target_date, dtime(hour, minute))
    created_dt = parse_iso(goal.get("created")) or datetime.now()

    total = (target_dt - created_dt).total_seconds()
    elapsed = (datetime.now() - created_dt).total_seconds()
    progress = 1.0 if total <= 0 else clamp(elapsed / total, 0.0, 1.0)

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
        "created_dt": created_dt,
        "target_dt": target_dt,
        "progress": progress,
    }


def show_calculation(goal: dict) -> None:
    result = calculate(goal)
    print()
    print(f"Goal: {goal.get('name', 'My goal')}")
    if result.get("error"):
        print(f"! {result['error']}")
        return
    if result["reached"]:
        print("Target already reached (target is zero or unset).")
        print(f"Target date: {result['today']:%d/%m/%Y} at {result['target_time']}")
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
    print(f"Expected date:        {result['target_date']:%d/%m/%Y} at {result['target_time']}")
    print(
        f"After final deposit:  {result['final_deposit_date']:%d/%m/%Y} at {result['target_time']}"
    )


def goal_status(goal: dict) -> str:
    result = calculate(goal)
    if result.get("error"):
        return "(set target & monthly)"
    if result["reached"]:
        return "reached"
    return f"{result['target_date']:%d/%m/%Y} {result['target_time']}"


# --------------------------------------------------------------------------- #
# countdown rendering
# --------------------------------------------------------------------------- #

GLYPHS = {
    "0": ["████", "█  █", "█  █", "█  █", "████"],
    "1": ["  █ ", "  █ ", "  █ ", "  █ ", "  █ "],
    "2": ["████", "   █", "████", "█   ", "████"],
    "3": ["████", "   █", "████", "   █", "████"],
    "4": ["█  █", "█  █", "████", "   █", "   █"],
    "5": ["████", "█   ", "████", "   █", "████"],
    "6": ["████", "█   ", "████", "█  █", "████"],
    "7": ["████", "   █", "   █", "   █", "   █"],
    "8": ["████", "█  █", "████", "█  █", "████"],
    "9": ["████", "█  █", "████", "   █", "████"],
    " ": ["    ", "    ", "    ", "    ", "    "],
}
COLON_GLYPH = [" ", "█", " ", "█", " "]


def number_rows(number: str) -> tuple[list[str], int]:
    rows = ["", "", "", "", ""]
    for index, char in enumerate(number):
        glyph = GLYPHS.get(char, GLYPHS[" "])
        for row in range(5):
            if index > 0:
                rows[row] += " "
            rows[row] += glyph[row]
    width = (len(number) * 5) - 1 if number else 0
    return rows, width


def human_duration(seconds: int) -> str:
    if seconds <= 0:
        return "reached"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if minutes:
        parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")
    if not parts:
        parts.append(f"{secs} second{'s' if secs != 1 else ''}")
    return ", ".join(parts[:2])


def compose_card(goal: dict, target_dt: datetime | None, created_dt: datetime,
                 now: datetime, max_card: int) -> list[tuple[str, str, bool]]:
    remaining = 0 if target_dt is None else max(0, int((target_dt - now).total_seconds()))
    days, rem = divmod(remaining, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    reached = target_dt is not None and remaining <= 0

    if days < 1000:
        days_str = f"{days:03d}"
    else:
        days_str = str(days)

    groups = [days_str, f"{hours:02d}", f"{minutes:02d}", f"{seconds:02d}"]
    labels = ["DAYS", "HOURS", "MINUTES", "SECONDS"]

    big_rows = ["", "", "", "", ""]
    label_line = ""
    for index, (number, label) in enumerate(zip(groups, labels)):
        if index > 0:
            for row in range(5):
                big_rows[row] += " " + COLON_GLYPH[row] + " "
            label_line += "   "
        rows, width = number_rows(number)
        for row in range(5):
            big_rows[row] += rows[row]
        label_line += center_text(label, width)

    big_width = max(len(row) for row in big_rows)

    if target_dt is None:
        target_line = "No target date yet"
    else:
        target_line = f"{target_dt:%d/%m/%Y} at {target_dt:%H:%M}"

    if target_dt is None or reached:
        remaining_text = "TARGET REACHED"
    else:
        remaining_text = human_duration(remaining) + " remaining"

    total = (target_dt - created_dt).total_seconds() if target_dt else 0
    progress = 1.0 if total <= 0 or target_dt is None else clamp(
        (now - created_dt).total_seconds() / total, 0.0, 1.0
    )
    bar_width = 38
    filled = int(round(progress * bar_width))
    bar = "█" * filled + "░" * (bar_width - filled)

    detail = f"{money(float(goal.get('target_amount') or 0))} target"
    monthly = float(goal.get("monthly_amount") or 0)
    if monthly > 0:
        detail += f"   ·   {money(monthly)} / month"

    accent = "accent"
    muted = "muted"
    text = "text"

    wide = [
        ("", text, False),
        ("TARGET COUNTDOWN", muted, False),
        (goal.get("name", "My goal"), text, True),
        ("", text, False),
    ]
    for row in big_rows:
        wide.append((row, accent, True))
    wide += [
        (label_line, muted, False),
        ("", text, False),
        (target_line, text, False),
        (detail, muted, False),
        ("", text, False),
        (bar, accent, False),
        (remaining_text, muted, False),
        ("", text, False),
        ("Press Q to return", "dim", False),
    ]

    # If the wide layout does not fit, fall back to a compact one.
    widest = max(len(line[0]) for line in wide)
    if widest + 6 <= max_card:
        return wide

    compact_number = f"{days_str}:{hours:02d}:{minutes:02d}:{seconds:02d}"
    compact = [
        ("", text, False),
        ("TARGET COUNTDOWN", muted, False),
        (goal.get("name", "My goal"), text, True),
        ("", text, False),
        (compact_number, accent, True),
        ("DAYS  HOURS  MINUTES  SECONDS", muted, False),
        ("", text, False),
        (target_line, text, False),
        (detail, muted, False),
        ("", text, False),
        (bar, accent, False),
        (remaining_text, muted, False),
        ("", text, False),
        ("Press Q to return", "dim", False),
    ]
    return compact


def palette() -> dict[str, str]:
    truecolor = "truecolor" in os.environ.get("COLORTERM", "").lower() or \
        "24bit" in os.environ.get("COLORTERM", "").lower()
    if truecolor:
        return {
            "screen": "\033[48;2;8;10;16m",
            "panel": "\033[48;2;14;18;28m",
            "border": "\033[38;2;66;82;108m",
            "text": "\033[38;2;232;240;252m",
            "muted": "\033[38;2;126;146;176m",
            "accent": "\033[38;2;86;230;198m",
            "dim": "\033[38;2;84;100;126m",
        }
    return {
        "screen": "\033[48;5;232m",
        "panel": "\033[48;5;234m",
        "border": "\033[38;5;240m",
        "text": "\033[38;5;255m",
        "muted": "\033[38;5;245m",
        "accent": "\033[38;5;49m",
        "dim": "\033[38;5;240m",
    }


RESET = "\033[0m"
BOLD = "\033[1m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
ALT_SCREEN = "\033[?1049h"
LEAVE_ALT = "\033[?1049l"


def render_ansi(goal: dict, target_dt: datetime | None, created_dt: datetime,
                width: int, height: int) -> str:
    colors = palette()
    now = datetime.now()
    lines = compose_card(goal, target_dt, created_dt, now, max(20, width - 2))

    max_len = max(len(line[0]) for line in lines)
    inner = max_len + 2
    card_w = inner + 4
    card_h = len(lines) + 2

    # Drop blank lines if the terminal is too short.
    while card_h > height - 2 and any(line[0] == "" for line in lines):
        for index in range(len(lines) - 1, -1, -1):
            if lines[index][0] == "":
                del lines[index]
                break
        card_h = len(lines) + 2

    start_row = max(1, (height - card_h) // 2 + 1)
    start_col = max(1, (width - card_w) // 2 + 1)

    out = [colors["screen"], "\033[2J"]
    blank = " " * width
    for row in range(1, height + 1):
        out.append(f"\033[{row};1H{blank}")

    border_top = "╭" + "─" * (card_w - 2) + "╮"
    border_bottom = "╰" + "─" * (card_w - 2) + "╯"
    out.append(f"\033[{start_row};{start_col}H{colors['panel']}{colors['border']}{border_top}{RESET}")

    for offset, (text, style, bold) in enumerate(lines, start=1):
        content = center_text(text[:inner], inner)
        fg = colors.get(style, colors["text"])
        prefix = BOLD if bold else ""
        row = (
            f"{colors['panel']}{colors['border']}│ "
            f"{prefix}{fg}{content}"
            f"{colors['border']} │{RESET}"
        )
        out.append(f"\033[{start_row + offset};{start_col}H{row}")

    bottom_row = start_row + len(lines) + 1
    out.append(f"\033[{bottom_row};{start_col}H{colors['panel']}{colors['border']}{border_bottom}{RESET}")
    return "".join(out)


def render_plain(goal: dict, target_dt: datetime | None, created_dt: datetime,
                 width: int = 64) -> str:
    now = datetime.now()
    lines = compose_card(goal, target_dt, created_dt, now, width - 2)
    max_len = max(len(line[0]) for line in lines)
    inner = max_len
    out = ["\n"]
    for text, _style, _bold in lines:
        out.append(center_text(text, inner) + "\n")
    return "".join(out)


def countdown(goal: dict) -> None:
    result = calculate(goal)
    if result.get("error"):
        print(f"\n! {result['error']}")
        return

    target_dt = result.get("target_dt")
    created_dt = result.get("created_dt") or datetime.now()

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(render_plain(goal, target_dt, created_dt))
        return

    fd = sys.stdin.fileno()
    old_attrs = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        sys.stdout.write(ALT_SCREEN + HIDE_CURSOR)
        sys.stdout.flush()
        while True:
            try:
                size = os.get_terminal_size(sys.stdout.fileno())
                width, height = size.columns, size.lines
            except OSError:
                width, height = shutil.get_terminal_size((80, 24))
            sys.stdout.write(render_ansi(goal, target_dt, created_dt, width, height))
            sys.stdout.flush()

            ready, _, _ = select.select([sys.stdin], [], [], 1.0)
            if ready:
                char = sys.stdin.read(1)
                if char in ("q", "Q", "\x1b", "\x03"):
                    break
    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
        sys.stdout.write(SHOW_CURSOR + RESET + LEAVE_ALT)
        sys.stdout.flush()


# --------------------------------------------------------------------------- #
# goal editing
# --------------------------------------------------------------------------- #

def save_goal(data: dict, password: str) -> None:
    save_data(data, password)


def set_goal_target(goal: dict, data: dict, password: str) -> None:
    ok, value = ask_amount(f"New target amount ({CURRENCY}): ")
    if not ok:
        return
    if value is None:
        print("Cancelled.")
        return
    goal["target_amount"] = value
    goal["updated"] = now_iso()
    save_goal(data, password)
    print(f"Saved. Target amount is now {money(value)}.")


def set_goal_monthly(goal: dict, data: dict, password: str) -> None:
    ok, value = ask_amount(f"Monthly savings amount ({CURRENCY}): ")
    if not ok:
        return
    if value is None:
        print("Cancelled.")
        return
    if value <= 0:
        print("! Monthly savings must be greater than zero.")
        return
    goal["monthly_amount"] = value
    goal["updated"] = now_iso()
    save_goal(data, password)
    print(f"Saved. Monthly savings is now {money(value)}.")


def set_goal_time(goal: dict, data: dict, password: str) -> None:
    ok, value = ask_time(goal.get("target_time") or "00:00")
    if not ok:
        return
    goal["target_time"] = value or "00:00"
    goal["updated"] = now_iso()
    save_goal(data, password)
    print(f"Saved. Target time is now {goal['target_time']}.")


def rename_goal(goal: dict, data: dict, password: str) -> None:
    text = input("New goal name: ").strip()
    if text == "":
        print("Cancelled.")
        return
    goal["name"] = sanitize_name(text) or goal["name"]
    goal["updated"] = now_iso()
    save_goal(data, password)
    print(f"Saved. Goal is now called '{goal['name']}'.")


def delete_goal(goal: dict, data: dict, password: str) -> bool:
    answer = input(f"Remove goal '{goal.get('name')}'? [y/N]: ").strip().lower()
    if answer not in ("y", "yes"):
        print("Cancelled.")
        return False
    data["goals"] = [item for item in data["goals"] if item is not goal]
    save_goal(data, password)
    print("Goal removed.")
    return True


def new_goal(data: dict, password: str) -> None:
    print("\nNew goal")
    name = input("Goal name: ").strip() or f"Goal {len(data['goals']) + 1}"
    ok, target = ask_amount(f"Target amount ({CURRENCY}, blank = 0): ")
    if not ok:
        return
    ok, monthly = ask_amount(f"Monthly savings ({CURRENCY}, blank = 0): ")
    if not ok:
        return
    ok, target_time = ask_time("00:00")
    if not ok:
        return

    goal = make_goal(
        name,
        target or 0.0,
        monthly or 0.0,
        target_time or "00:00",
    )
    data["goals"].append(goal)
    save_goal(data, password)
    print(f"Saved new goal '{goal['name']}'.")


def pick_goal(data: dict, prompt: str) -> dict | None:
    goals = data.get("goals", [])
    if not goals:
        print("! No goals yet. Add one first.")
        return None
    if len(goals) == 1:
        return goals[0]
    print()
    for index, goal in enumerate(goals, 1):
        print(f"  {index}) {goal.get('name')}  [{goal_status(goal)}]")
    choice = input(prompt).strip()
    if not choice.isdigit():
        return None
    number = int(choice)
    if 1 <= number <= len(goals):
        return goals[number - 1]
    print("! Unknown goal.")
    return None


# --------------------------------------------------------------------------- #
# menus
# --------------------------------------------------------------------------- #

def show_data(data: dict) -> None:
    print()
    if not data["goals"]:
        print("No goals saved yet.")
    for index, goal in enumerate(data["goals"], 1):
        print(f"{index}) {goal.get('name')}")
        print(f"   Target:   {money(float(goal.get('target_amount') or 0))}")
        print(f"   Monthly:  {money(float(goal.get('monthly_amount') or 0))}")
        print(f"   Time:     {goal.get('target_time')}")
        print(f"   Created:  {goal.get('created')}")
        print(f"   Updated:  {goal.get('updated')}")
        print(f"   Status:   {goal_status(goal)}")
    print()
    print(f"Currency:      {CURRENCY}")
    print(f"Data file:     {DATA_FILE}")
    print(f"Password file: {PASSWORD_FILE}")


def goal_menu(goal: dict, data: dict, password: str) -> None:
    while True:
        clear_screen()
        result = calculate(goal)
        print("=" * 52)
        print(f"  Goal: {goal.get('name')}")
        print("=" * 52)
        print(f"  Target:   {money(float(goal.get('target_amount') or 0))}")
        print(f"  Monthly:  {money(float(goal.get('monthly_amount') or 0))}")
        print(f"  Time:     {goal.get('target_time')}")
        if result.get("error"):
            print(f"  Status:   {result['error']}")
        elif result["reached"]:
            print("  Status:   target reached")
        else:
            print(f"  Expected: {result['target_date']:%d/%m/%Y} at {result['target_time']}")
        print("-" * 52)
        print("  1) Change target amount")
        print("  2) Change monthly savings")
        print("  3) Change target time")
        print("  4) Start countdown  <<<")
        print("  5) Rename goal")
        print("  6) Remove goal")
        print("  0) Back")
        print("=" * 52)
        choice = input("Choose an option: ").strip()

        if choice in ("0", "q", "Q"):
            return
        if choice == "1":
            set_goal_target(goal, data, password)
        elif choice == "2":
            set_goal_monthly(goal, data, password)
        elif choice == "3":
            set_goal_time(goal, data, password)
        elif choice == "4":
            countdown(goal)
        elif choice == "5":
            rename_goal(goal, data, password)
        elif choice == "6":
            if delete_goal(goal, data, password):
                return
        else:
            print("! Unknown option.")
        pause()


def print_goal_list(data: dict) -> None:
    goals = data.get("goals", [])
    if not goals:
        print("  No goals yet. Press N to add your first goal.")
        return
    for index, goal in enumerate(goals, 1):
        name = goal.get("name", "My goal")
        if len(name) > 18:
            name = name[:17] + "…"
        target = money(float(goal.get("target_amount") or 0))
        monthly = money(float(goal.get("monthly_amount") or 0))
        print(f"  {index}) {name:<18} {target:>10} / {monthly:>10} pm")
        print(f"       -> {goal_status(goal)}   [C{index} countdown]")


def print_menu(data: dict) -> None:
    clear_screen()
    print("=" * 58)
    print("  Savings Calculator  (Python)")
    print("=" * 58)
    print_goal_list(data)
    print("-" * 58)
    print("  N) New goal")
    print("  C) Countdown a goal    (or C1, C2, ... for a specific goal)")
    print("  D) Remove a goal")
    print("  P) Change password")
    print("  S) Show saved data")
    print("  0) Lock and exit")
    print("=" * 58)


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


def menu_loop(data: dict, password: str) -> None:
    while True:
        print_menu(data)
        choice = input("Choose a goal number or option: ").strip().lower()

        if choice in ("0", "q", "exit", "quit"):
            try:
                save_data(data, password)
            except AppError as exc:
                print(f"! {exc}")
            print("Locked. Goodbye.")
            return

        if choice.isdigit():
            index = int(choice)
            goals = data.get("goals", [])
            if 1 <= index <= len(goals):
                goal_menu(goals[index - 1], data, password)
            else:
                print("! Unknown goal.")
                pause()
            continue

        # Per-goal countdown shortcut: c1, c2, ...
        if len(choice) > 1 and choice[0] == "c" and choice[1:].isdigit():
            index = int(choice[1:])
            goals = data.get("goals", [])
            if 1 <= index <= len(goals):
                countdown(goals[index - 1])
            else:
                print("! Unknown goal.")
            pause()
            continue

        if choice == "n":
            new_goal(data, password)
        elif choice == "c":
            goal = pick_goal(data, "Countdown which goal number? ")
            if goal is not None:
                countdown(goal)
        elif choice == "d":
            goal = pick_goal(data, "Remove which goal number? ")
            if goal is not None:
                delete_goal(goal, data, password)
        elif choice == "p":
            password = change_password(data, password)
        elif choice == "s":
            show_data(data)
        else:
            print("! Unknown option.")
        pause()


# --------------------------------------------------------------------------- #
# unlocking
# --------------------------------------------------------------------------- #

def unlock() -> tuple[dict, str]:
    if not PASSWORD_FILE.exists() and not DATA_FILE.exists():
        write_password_file(DEFAULT_PASSWORD)
        data = default_data()
        save_data(data, DEFAULT_PASSWORD)
        print("First run: created data.dat, password.txt and settings.json.")
        print(f"The default password is '{DEFAULT_PASSWORD}'.")
        print("Change it with menu option P.")
        return data, DEFAULT_PASSWORD

    if DATA_FILE.exists() and not PASSWORD_FILE.exists():
        print("password.txt is missing. Enter the password used for data.dat to rebuild it.")
        for _attempt in range(3):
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
