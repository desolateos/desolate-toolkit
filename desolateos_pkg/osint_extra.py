import os
import re
from html import unescape
from urllib.parse import quote

from .ui import (
    CYAN,
    GREEN,
    GREY,
    MAGENTA,
    RESET,
    WHITE,
    YELLOW,
    clean_text,
    fail,
    info,
    kv,
    ok,
    section,
    warn,
)
from .utils import describe_error, http_get, is_valid_email_syntax, safe_text


def breach_lookup(query):
    q = query.strip()
    section(f"LeakCheck Public Breach Search: {q}")
    if not q:
        fail("Empty query")
        return None

    info("Querying leakcheck.io public API...")
    try:
        r = http_get("https://leakcheck.io/api/public", params={"check": q}, timeout=25)
        d = r.json()
    except Exception as e:
        fail(f"leakcheck.io request failed: {describe_error(e)}")
        return None

    if not d.get("success"):
        warn("leakcheck.io returned no usable result for this query")
        return {"query": q, "success": False}

    found = d.get("found")
    fields = d.get("fields") or []
    sources = d.get("sources") or []
    result = {"query": q, "found": found, "fields": fields, "sources": sources}

    kv("Query", q, MAGENTA)
    kv("Records Found", found if found is not None else "unknown", GREEN if found else WHITE)
    if fields:
        kv("Exposed Field Types", ", ".join(str(f) for f in fields[:15]))

    if sources:
        print()
        ok("Breach / Source Names:")
        for s in sources[:40]:
            if isinstance(s, dict):
                name = s.get("name") or s.get("title") or s.get("source") or "?"
                date = s.get("date") or ""
                label = f"{name} ({date})" if date else str(name)
            else:
                label = str(s)
            print(f"  {GREEN}[+]{RESET} {WHITE}{clean_text(label[:200])}{RESET}")
        if len(sources) > 40:
            info(f"... and {len(sources) - 40} more source(s)")
    else:
        info("No public breach sources listed for this query")

    ok("Done")
    return result


def stealer_check(email):
    addr = email.strip().lower()
    section(f"Infostealer Log Check (Hudson Rock): {addr}")
    if not is_valid_email_syntax(addr):
        fail("Invalid email syntax")
        return None

    info("Querying Hudson Rock Cavalier public API...")
    try:
        r = http_get(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
            params={"email": addr},
            timeout=25,
        )
    except Exception as e:
        fail(f"Request failed: {describe_error(e)}")
        return None

    try:
        d = r.json()
    except Exception:
        msg = safe_text((r.text or "").strip()[:200])
        fail(f"API returned HTTP {r.status_code}: {msg or 'non-JSON response'}")
        return None

    stealers = d.get("stealers") or []
    total = d.get("total", len(stealers))

    def _safe_entry(item):
        entry = dict(item)
        for secret_key in ("top_passwords", "top_logins"):
            if secret_key in entry:
                entry[secret_key] = {"count": len(entry.get(secret_key) or []), "values": "hidden"}
        return entry

    result = {"email": addr, "total": total, "stealers": [_safe_entry(s) for s in stealers if isinstance(s, dict)]}

    if not stealers:
        ok("No infostealer log entries found for this email")
        return result

    warn(f"FOUND: {total} compromised device record(s) tied to this email")
    for i, item in enumerate(stealers[:10], 1):
        print()
        ok(f"Compromised Device #{i}")
        kv("Date Compromised", item.get("date_compromised"))
        kv("Computer Name", item.get("computer_name"))
        kv("Operating System", item.get("operating_system"))
        kv("Malware Path", item.get("malware_path"))
        kv("IP Address", item.get("ip"))
        av = item.get("antiviruses") or []
        if av:
            kv("Antiviruses", ", ".join(str(a) for a in av[:6]))
        kv("User Services", item.get("total_user_services"))
        tp = item.get("top_passwords") or []
        tl = item.get("top_logins") or []
        kv("Passwords in Log", f"{len(tp)} entr{'y' if len(tp) == 1 else 'ies'} (values hidden)")
        kv("Logins in Log", f"{len(tl)} entr{'y' if len(tl) == 1 else 'ies'} (values hidden)")

    if len(stealers) > 10:
        info(f"... and {len(stealers) - 10} more record(s)")

    warn("If this is YOUR email: rotate every password kept in browsers and password managers.")
    ok("Done")
    return result


def _print_instagram(result):
    kv("Username", result.get("username"), MAGENTA)
    if result.get("full_name"):
        kv("Full Name", result["full_name"], WHITE)
    if result.get("biography"):
        kv("Biography", result["biography"][:160])
    kv("Followers", result.get("followers"), GREEN)
    kv("Following", result.get("following"))
    kv("Posts", result.get("posts"))
    if result.get("is_private") is not None:
        kv("Private Account", "YES" if result["is_private"] else "No", YELLOW if result["is_private"] else WHITE)
    if result.get("is_verified"):
        kv("Verified", "YES", GREEN)
    if result.get("external_url"):
        kv("External URL", result["external_url"], CYAN)
    if result.get("engine"):
        print(f"  {GREY}│ source: {result['engine']}{RESET}")


def instagram_lookup(username):
    u = username.strip().lstrip("@")
    section(f"Instagram Profile Lookup: {u}")
    if not re.fullmatch(r"[A-Za-z0-9._]{1,30}", u):
        fail("Invalid username")
        return None

    try:
        import instaloader

        loader = instaloader.Instaloader(quiet=True, max_connection_attempts=1)
        profile = instaloader.Profile.from_username(loader.context, u)
        result = {
            "username": getattr(profile, "username", u),
            "full_name": getattr(profile, "full_name", None),
            "biography": getattr(profile, "biography", None),
            "followers": getattr(profile, "followers", None),
            "following": getattr(profile, "followees", None),
            "posts": getattr(profile, "mediacount", None),
            "is_private": getattr(profile, "is_private", None),
            "is_verified": getattr(profile, "is_verified", None),
            "external_url": getattr(profile, "external_url", None),
            "engine": "instaloader",
        }
        _print_instagram(result)
        ok("Done")
        return result
    except ImportError:
        info("instaloader not installed — using public page metadata fallback")
    except Exception as e:
        warn(f"instaloader lookup failed: {type(e).__name__} — trying page metadata fallback")

    try:
        r = http_get(
            f"https://www.instagram.com/{quote(u)}/",
            headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
            timeout=15,
            allow_redirects=True,
        )
    except Exception as e:
        fail(f"Request failed: {type(e).__name__}")
        return None

    if r.status_code == 404:
        fail("Profile not found")
        return None

    html = r.text or ""

    def meta(prop):
        m = re.search(rf'<meta[^>]+property="{re.escape(prop)}"[^>]+content="([^"]*)"', html)
        if not m:
            m = re.search(rf'<meta[^>]+content="([^"]*)"[^>]+property="{re.escape(prop)}"', html)
        return unescape(m.group(1)) if m else None

    title = meta("og:title") or ""
    desc = meta("og:description") or ""
    image = meta("og:image")

    if not title and "accounts/login" in (r.url or ""):
        warn("Instagram served a login wall — install instaloader (pip install instaloader) for richer data")

    def _count(pattern):
        m = re.search(pattern, desc, re.I)
        return m.group(1).replace(",", "") if m else None

    followers = _count(r"([\d.,]+[KMB]?)\s+Followers?")
    following = _count(r"([\d.,]+[KMB]?)\s+Following")
    posts = _count(r"([\d.,]+[KMB]?)\s+Posts?")

    full_name = None
    handle = u
    tm = re.match(r"^(.*?)\s*\(@([^)]+)\)", title)
    if tm:
        full_name = tm.group(1).strip() or None
        handle = tm.group(2)
    elif title:
        full_name = title.split("•")[0].strip() or None

    ext = None
    em = re.search(r'\\?"external_url\\?"\s*:\s*\\?"(https?://[^"\\]+)', html)
    if not em:
        em = re.search(r'"external_url"\s*:\s*"(https?://[^"]+)"', html)
    if em:
        ext = em.group(1)

    result = {
        "username": handle,
        "full_name": full_name,
        "followers": followers,
        "following": following,
        "posts": posts,
        "external_url": ext,
        "avatar_url": image,
        "og_description": desc or None,
        "engine": "meta-tags",
    }
    _print_instagram(result)
    if image:
        kv("Avatar URL", image, CYAN)
    ok("Done")
    return result


def gender_guess(name):
    n = name.strip()
    section(f"Genderize.io — Name to Gender: {n}")
    if not n:
        fail("Empty name")
        return None

    try:
        r = http_get("https://api.genderize.io/", params={"name": n}, timeout=15)
        d = r.json()
    except Exception as e:
        fail(f"Request failed: {type(e).__name__}")
        return None

    result = {
        "name": d.get("name", n),
        "gender": d.get("gender"),
        "probability": d.get("probability"),
        "count": d.get("count"),
    }

    kv("Name", result["name"], MAGENTA)
    g = result["gender"]
    if g:
        kv("Predicted Gender", g.title(), GREEN if g == "male" else MAGENTA)
    else:
        kv("Predicted Gender", "N/A")
    if result["probability"] is not None:
        kv("Probability", f"{round(result['probability'] * 100)}%")
    if result["count"] is not None:
        kv("Sample Count", result["count"])

    ok("Done")
    return result


def hunter_verify(email):
    addr = email.strip().lower()
    section(f"Hunter.io Email Verifier: {addr}")
    if not is_valid_email_syntax(addr):
        fail("Invalid email syntax")
        return None

    key = os.environ.get("HUNTER_API_KEY", "").strip()
    if not key:
        fail("HUNTER_API_KEY env var is not set.")
        info("Get a free key at https://hunter.io/api-keys and run: set HUNTER_API_KEY=your_key")
        return None

    try:
        r = http_get(
            "https://api.hunter.io/v2/email-verifier",
            params={"email": addr, "api_key": key},
            timeout=20,
        )
        d = r.json()
    except Exception as e:
        fail(f"Request failed: {type(e).__name__} (API key hidden)")
        return None

    if r.status_code != 200 or "data" not in d:
        fail(f"Hunter.io error: {safe_text(d.get('errors') or r.status_code, 160)}")
        return None

    data = d.get("data") or {}
    result = {"email": addr, **data}

    status = data.get("status")
    score = data.get("score")
    kv("Email", data.get("email", addr), MAGENTA)
    kv("Status", status, GREEN if status in ("valid", "accept_all") else (YELLOW if status == "webmail" else RED if status == "invalid" else WHITE))
    kv("Result", data.get("result"))
    if score is not None:
        kv("Score", f"{score}/100", GREEN if score >= 70 else (YELLOW if score >= 40 else RED))
    kv("Gibberish", data.get("gibberish"))
    kv("Disposable", data.get("disposable"))
    kv("Webmail", data.get("webmail"))
    kv("Accept All", data.get("accept_all"))
    kv("Block", data.get("block"))
    mx = data.get("mx_records") or []
    if mx:
        kv("MX Records", ", ".join(str(m) for m in mx[:5]))
    kv("SMTP Server", data.get("smtp_server"))
    kv("SMTP Check", data.get("smtp_check"))

    ok("Done")
    return result


def phone_validate_api(number):
    num = number.strip()
    section(f"NumLookup Phone Validation: {num}")
    if not re.fullmatch(r"\+?[0-9][0-9\s\-().]{5,24}", num):
        fail("Invalid phone number (digits, spaces, +, -, parentheses only)")
        return None

    key = os.environ.get("NUMLOOKUP_API_KEY", "").strip()
    if not key:
        fail("NUMLOOKUP_API_KEY env var is not set.")
        info("Register a free key at https://numlookupapi.com and run: set NUMLOOKUP_API_KEY=your_key")
        return None

    try:
        r = http_get(
            f"https://api.numlookupapi.com/v1/validate/{quote(num, safe='')}",
            params={"apikey": key},
            timeout=20,
        )
        d = r.json()
    except Exception as e:
        fail(f"Request failed: {type(e).__name__} (API key hidden)")
        return None

    if r.status_code != 200 or d.get("valid") is None and "error" in d:
        fail(f"numlookupapi error: {safe_text(d.get('error') or r.status_code, 160)}")
        return None

    result = d
    kv("Valid", "YES" if d.get("valid") else "NO", GREEN if d.get("valid") else RED)
    kv("Number", d.get("number"))
    kv("Local Format", d.get("local_format"))
    kv("International", d.get("international_format"), CYAN)
    kv("Country", f"{d.get('country_name')} (+{str(d.get('country_prefix', '')).lstrip('+')})", MAGENTA)
    kv("Location", d.get("location"))
    kv("Carrier", d.get("carrier"))
    kv("Line Type", d.get("line_type"), GREEN if d.get("line_type") else WHITE)

    ok("Done")
    return result
