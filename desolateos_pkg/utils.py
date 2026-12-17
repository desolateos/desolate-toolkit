import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from .ui import CYAN, RESET, ok, warn

DISCORD_EPOCH_MS = 1420070400000
MAX_HTTP_TIMEOUT = 120

DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) desolateos-osint/2.1",
    "Accept": "application/json",
}

GITHUB_API = "https://api.github.com"

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def safe_text(value, max_len=None):
    if value is None:
        return ""
    text = _CTRL_RE.sub("", str(value))
    if max_len and len(text) > max_len:
        text = text[:max_len - 1] + "…"
    return text


def describe_error(exc, max_len=160):
    text = safe_text(exc, max_len)
    return re.sub(r"\?[^\s'\"]*", "?…", text)


def clean_host(raw):
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text or len(text) > 2048 or _CTRL_RE.search(text):
        return ""
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    else:
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in text:
            text = text.rsplit("@", 1)[1]
        if text.count(":") == 1:
            text = text.split(":", 1)[0]
        host = text
    host = host.strip().strip(".").lower()
    if not host or len(host) > 253:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    return host if _HOST_RE.fullmatch(host) else ""


def create_session():
    s = requests.Session()
    s.headers.update(DEFAULT_HEADERS)
    s.max_redirects = 10
    return s

SESSION = create_session()


def http_get(url, timeout=15, **kwargs):
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// and https:// URLs are allowed")
    try:
        timeout = max(1.0, min(float(timeout), float(MAX_HTTP_TIMEOUT)))
    except (TypeError, ValueError):
        timeout = 15.0
    kwargs.pop("verify", None)
    headers = {**DEFAULT_HEADERS, **kwargs.pop("headers", {})}
    return SESSION.get(url, headers=headers, timeout=timeout, verify=True, **kwargs)


def github_headers():
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def snowflake_to_dt(snowflake):
    text = str(snowflake).strip()
    if not re.fullmatch(r"\d{1,20}", text):
        raise ValueError("Snowflake must be a decimal number")
    sid = int(text)
    if sid < 4194304:
        raise ValueError("Snowflake ID is too small")
    ms = (sid >> 22) + DISCORD_EPOCH_MS
    dt = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    if dt.year < 2015 or dt.year > 2100:
        raise ValueError("Snowflake timestamp out of valid range")
    return dt


def snowflake_to_date(snowflake):
    return snowflake_to_dt(snowflake).strftime("%Y-%m-%d %H:%M:%S UTC")


def pretty_date(iso):
    if not iso:
        return "N/A"
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(iso)


def extract_domain(raw):
    return clean_host(raw)


def is_valid_email_syntax(email):
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}", email.strip()))


def offer_save(prefix, data):
    try:
        ans = input(f"\n  {CYAN}[?]{RESET} Save report to file? (y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if ans not in ("y", "yes", "д", "да"):
        return None

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_prefix = re.sub(r"[^A-Za-z0-9._-]+", "_", prefix).strip("_") or "report"
    filename = f"desolateos_{safe_prefix}_{ts}.json"
    try:
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        ok(f"Saved report -> {filename}")
        return filename
    except OSError as e:
        warn(f"Could not save file: {e}")
        return None
