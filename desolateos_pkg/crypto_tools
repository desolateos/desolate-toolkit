import base64
import binascii
import hashlib
import json
import math
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

from .ui import (
    CYAN,
    GREEN,
    GREY,
    MAGENTA,
    RED,
    RESET,
    WHITE,
    YELLOW,
    clean_text,
    fail,
    info,
    kv,
    ok,
    prompt,
    section,
    warn,
)

HEX_LENGTHS = {
    8: ["CRC32 / short checksum"],
    16: ["MySQL OLD (mysql323)", "short MD5 fragment"],
    32: ["MD5", "NTLM", "MD4", "LM-half", "MySQL4.1*41"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "GOST R 34.11-94"],
    96: ["SHA-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}

PREFIX_PATTERNS = [
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt password hash"),
    (r"^\$argon2(id|i|d)\$", "Argon2 password hash"),
    (r"^\$6\$[./A-Za-z0-9]{8,}", "SHA-512 crypt (sha512crypt)"),
    (r"^\$5\$[./A-Za-z0-9]{8,}", "SHA-256 crypt (sha256crypt)"),
    (r"^\$1\$[./A-Za-z0-9]{8,}", "MD5 crypt (md5crypt)"),
    (r"^\$apr1\$", "Apache APR1-MD5 hash"),
    (r"^\$y\$", "yescrypt hash"),
    (r"^\$7\$", "scrypt hash"),
    (r"^\$H\$|^\$P\$", "phpass (WordPress/phpBB) hash"),
    (r"^\$2a\$|^\$2b\$|^\$2y\$", "bcrypt variant"),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL4.1 (41-char) password hash"),
]


def hash_identifier(h):
    s = (h or "").strip()
    section(f"Hash Identifier: {s[:60]}{'...' if len(s) > 60 else ''}")
    if not s:
        fail("Empty input")
        return None

    candidates = []
    notes = []

    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", s) and s.count(".") == 2:
        candidates.append(("JWT (JSON Web Token)", "high"))
        try:
            hdr = s.split(".")[0]
            hdr += "=" * (-len(hdr) % 4)
            decoded = base64.urlsafe_b64decode(hdr).decode("utf-8", "replace")
            notes.append(f"JWT header: {decoded[:120]}")
        except Exception:
            pass

    for pattern, name in PREFIX_PATTERNS:
        if re.search(pattern, s):
            candidates.append((name, "high"))
            break

    if re.fullmatch(r"[0-9a-fA-F]+", s):
        names = HEX_LENGTHS.get(len(s))
        if names:
            for n in names:
                candidates.append((n, "medium" if len(names) > 1 else "high"))
            if len(names) > 1:
                notes.append(f"{len(s)}-char hex is ambiguous: could be any of {', '.join(names)}")
        else:
            notes.append(f"{len(s)}-char hex string — uncommon length, possibly truncated or custom hash")
    else:
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s) and len(s) % 4 == 0 and len(s) >= 8:
            candidates.append(("Base64-encoded data", "low"))
            notes.append("valid Base64 charset — may be encoded text/binary, not a hash")
        if re.search(r"(%[0-9A-Fa-f]{2})+", s):
            candidates.append(("URL-encoded data", "medium"))
        if s.startswith(("{", "[")):
            candidates.append(("JSON / structured text", "medium"))

    if not candidates:
        candidates.append(("Unknown / plain text", "low"))

    seen = set()
    uniq = []
    for name, conf in candidates:
        if name not in seen:
            seen.add(name)
            uniq.append((name, conf))

    result = {"input": s, "candidates": [{"type": n, "confidence": c} for n, c in uniq], "notes": notes}

    ok("Identification results:")
    for i, (name, conf) in enumerate(uniq, 1):
        color = GREEN if conf == "high" else (YELLOW if conf == "medium" else GREY)
        print(f"  {GREEN}[{i}]{RESET} {color}{name:<38}{RESET} {GREY}({conf} confidence){RESET}")
    for n in notes:
        info(n)
    if len(uniq) > 1:
        info("Multiple candidates — verify against a known plaintext hash if unsure.")
    ok("Done")
    return result

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345", "12345678", "qwerty",
    "abc123", "111111", "123123", "admin", "letmein", "welcome",
    "monkey", "dragon", "football", "baseball", "iloveyou", "trustno1",
    "sunshine", "master", "shadow", "superman", "michael", "ninja",
    "mustang", "password1", "password123", "qwerty123", "1q2w3e4r",
    "zaq12wsx", "login", "starwars", "solo", "princess", "passw0rd",
    "qazwsx", "654321", "555555", "lovely", "freedom", "whatever",
    "qazwsxedc", "killer", "jordan", "hunter", "buster", "soccer",
    "harley", "batman", "andrew", "tigger", "robert", "soccer1",
    "charlie", "aa123456", "donald", "welcome1", "admin123", "root",
    "toor", "test", "guest", "changeme", "default", "p@ssw0rd",
    "pass", "passwd", "secret", "hello", "freedom1", "whatever1",
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx", "q1w2e3r4",
}

KEYBOARD_WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz", "qwe123", "1q2w3e"]
SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop"]


def _has_sequence(s):
    low = s.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - 3):
            if seq[i:i + 4] in low:
                return True
    return False


def _has_repeat(s):
    return bool(re.search(r"(.)\1{2,}", s))


def _has_keyboard_walk(s):
    low = s.lower()
    return any(w in low for w in KEYBOARD_WALKS)


def _fmt_seconds(sec):
    if sec < 1:
        return "< 1 second"
    if sec < 60:
        return f"{sec:.1f} seconds"
    if sec < 3600:
        return f"{sec / 60:.1f} minutes"
    if sec < 86400:
        return f"{sec / 3600:.1f} hours"
    if sec < 31536000:
        return f"{sec / 86400:.1f} days"
    return f"{sec / 31536000:.1f} years"


def password_strength(pw):
    section("Password Strength Analyzer")
    pwd = pw or ""
    if not pwd:
        fail("Empty password")
        return None

    length = len(pwd)
    has_lower = any(c.islower() for c in pwd)
    has_upper = any(c.isupper() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    has_symbol = any(not c.isalnum() for c in pwd)

    pool = (26 if has_lower else 0) + (26 if has_upper else 0) + \
           (10 if has_digit else 0) + (33 if has_symbol else 0)
    entropy = length * math.log2(pool) if pool else 0.0

    is_common = pwd.lower() in COMMON_PASSWORDS
    seq = _has_sequence(pwd)
    rep = _has_repeat(pwd)
    kb = _has_keyboard_walk(pwd)

    penalties = 0
    reasons = []
    if is_common:
        penalties += 60
        reasons.append("found in common-password lists")
    if seq:
        penalties += 15
        reasons.append("contains keyboard/alphabet sequence")
    if rep:
        penalties += 10
        reasons.append("contains repeated characters")
    if kb:
        penalties += 10
        reasons.append("matches keyboard walk pattern")
    if length < 8:
        penalties += 20
        reasons.append("shorter than 8 characters")
    elif length < 12:
        penalties += 8
        reasons.append("shorter than 12 characters")

    raw = entropy * 1.6 - penalties
    score = int(max(0, min(100, round(raw))))
    if score < 25:
        label, lcol = "Very Weak", RED
    elif score < 45:
        label, lcol = "Weak", RED
    elif score < 65:
        label, lcol = "Fair", YELLOW
    elif score < 85:
        label, lcol = "Good", CYAN
    else:
        label, lcol = "Strong", GREEN

    guesses = 2 ** entropy if entropy else 0
    offline = guesses / 1e10
    online = guesses / 100

    result = {
        "length": length, "entropy_bits": round(entropy, 1), "score": score,
        "label": label, "common": is_common, "reasons": reasons,
        "offline_crack_time": _fmt_seconds(offline),
        "online_crack_time": _fmt_seconds(online),
    }

    kv("Length", length)
    kv("Character Classes", f"{'lower ' if has_lower else ''}{'UPPER ' if has_upper else ''}{'digit ' if has_digit else ''}{'symbol' if has_symbol else ''}".strip() or "none")
    kv("Entropy", f"{entropy:.1f} bits", CYAN)
    kv("Score", f"{score}/100 — {label}", lcol)
    kv("Offline Crack Time", f"@10^10 guesses/s: {result['offline_crack_time']}", YELLOW)
    kv("Online Crack Time", f"@100 guesses/s: {result['online_crack_time']}")

    if reasons:
        print()
        warn("Issues found:")
        for r_ in reasons:
            print(f"  {RED}[-]{RESET} {WHITE}{r_}{RESET}")
    if is_common:
        warn("This password appears in public breach dictionaries — never reuse it.")

    ok("Done")
    return result


def _b64url_decode(segment):
    seg = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(seg.encode())


def jwt_decode(token):
    tok = (token or "").strip()
    section("JWT Decoder")
    parts = tok.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        fail("Not a valid compact JWS (expected header.payload.signature)")
        return None

    header_raw = payload_raw = b""
    try:
        header_raw = _b64url_decode(parts[0])
        header = json.loads(header_raw.decode("utf-8", "replace"))
        if not isinstance(header, dict):
            raise ValueError("header is not a JSON object")
    except Exception as e:
        fail(f"Cannot decode header: {type(e).__name__}")
        return None
    try:
        payload_raw = _b64url_decode(parts[1])
        payload = json.loads(payload_raw.decode("utf-8", "replace"))
        if not isinstance(payload, dict):
            payload = {}
            warn("Payload is not a JSON object")
    except Exception:
        payload = {}
        warn("Payload is not valid JSON (may be encrypted/JWE)")

    result = {"header": header, "payload": payload, "signature_len": len(parts[2])}

    print()
    ok("Header:")
    print(json.dumps(header, indent=2, ensure_ascii=False))
    print()
    ok("Payload (claims):")
    if payload:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"  {GREY}│ raw: {payload_raw[:120]!r}{RESET}")

    print()
    alg = str(header.get("alg", "?")).upper()
    kv("Algorithm", alg, MAGENTA)
    if alg == "NONE":
        warn("alg=none — if the server accepts unsigned tokens this is critical")
    elif alg.startswith("HS"):
        info("HS* = symmetric signature — brute-forceable if the secret is weak")
    elif alg.startswith(("RS", "ES", "PS")):
        info("Asymmetric signature — cannot be forged without the private key")
    if header.get("jku") or header.get("x5u"):
        warn(f"Token references external key URL: {header.get('jku') or header.get('x5u')} (check for key-confusion attacks)")
    if header.get("kid"):
        kv("Key ID (kid)", str(header["kid"])[:80])

    now = time.time()
    for claim, label in (("exp", "Expires"), ("iat", "Issued At"), ("nbf", "Not Before")):
        val = payload.get(claim)
        if isinstance(val, (int, float)) and 0 <= val <= 32503680000:
            try:
                dt = datetime.fromtimestamp(val, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                kv(label, f"{val} (out-of-range timestamp)", YELLOW)
                continue
            kv(label, dt.strftime("%Y-%m-%d %H:%M:%S UTC"))
            if claim == "exp":
                delta = val - now
                if delta < 0:
                    warn(f"Token EXPIRED {-delta / 3600:.1f}h ago")
                else:
                    kv("Time Left", _fmt_seconds(delta), GREEN if delta > 3600 else YELLOW)
            if claim == "nbf" and val > now:
                warn("Token is not valid yet (nbf in future)")
        elif val is not None:
            kv(label, str(val)[:60], YELLOW)

    for claim in ("iss", "sub", "aud", "jti", "scope"):
        if payload.get(claim) is not None:
            kv(claim.upper(), str(payload[claim])[:100])

    kv("Signature", f"{len(parts[2])} chars (not verified — needs the secret)", GREY)
    ok("Done")
    return result

HASH_ALGOS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
              "sha3_256", "sha3_512", "blake2s", "blake2b"]
MAX_HASH_FILE = 64 * 1024 * 1024


def hash_calculator(source=None):
    section("Hash Calculator")
    if source is None or not str(source).strip():
        source = prompt("text to hash OR path to file")
    src = str(source).strip()
    if not src:
        fail("Empty input")
        return None

    label = None
    if os.path.isfile(src) and os.path.getsize(src) <= MAX_HASH_FILE:
        try:
            with open(src, "rb") as f:
                data = f.read()
            label = f"file: {src} ({len(data)} bytes)"
        except OSError as e:
            fail(f"Cannot read file: {e}")
            return None
    else:
        data = src.encode("utf-8")
        label = f"text: {src[:60]}{'...' if len(src) > 60 else ''} ({len(data)} bytes)"

    kv("Input", label, CYAN)
    digests = {}
    print()
    ok("Digests:")
    for algo in HASH_ALGOS:
        try:
            h = hashlib.new(algo, data).hexdigest()
        except Exception:
            continue
        digests[algo] = h
        print(f"  {GREEN}{algo:<10}{RESET} {WHITE}{h}{RESET}")

    ok("Done")
    return {"input": label, "digests": digests}

CODEC_MODES = {
    "b64e": ("Base64 encode", lambda s: base64.b64encode(s.encode()).decode()),
    "b64d": ("Base64 decode", lambda s: base64.b64decode(s).decode("utf-8", "replace")),
    "b64ue": ("Base64URL encode", lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")),
    "b64ud": ("Base64URL decode", lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")),
    "urle": ("URL percent-encode", lambda s: urllib.parse.quote(s, safe="")),
    "urld": ("URL percent-decode", lambda s: urllib.parse.unquote(s)),
    "hexe": ("Hex encode", lambda s: s.encode().hex()),
    "hexd": ("Hex decode", lambda s: bytes.fromhex(s).decode("utf-8", "replace")),
}


def _auto_codec(s):
    if re.search(r"%[0-9A-Fa-f]{2}", s):
        try:
            out = urllib.parse.unquote(s)
            if out != s:
                return "urld", out
        except Exception:
            pass
    compact = re.sub(r"\s+", "", s)
    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0 and len(compact) >= 8:
        try:
            out = bytes.fromhex(compact).decode("utf-8")
            if all(32 <= ord(c) < 127 or c in "\n\r\t" for c in out):
                return "hexd", out
        except Exception:
            pass
    if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", compact) and len(compact) >= 4:
        try:
            out = base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8")
            if out and all(32 <= ord(c) < 127 or c in "\n\r\t" for c in out):
                return "b64ud", out
        except Exception:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) % 4 == 0 and len(compact) >= 4:
        try:
            out = base64.b64decode(compact).decode("utf-8")
            if out and all(32 <= ord(c) < 127 or c in "\n\r\t" for c in out):
                return "b64d", out
        except Exception:
            pass
    return "b64e", base64.b64encode(s.encode()).decode()


def codec_utils(text=None, mode=None):
    section("Codec Utils — Base64 / URL / Hex")

    if text is None or not str(text).strip():
        text = prompt("text to convert")
    s = str(text)
    if not s.strip():
        fail("Empty input")
        return None

    if mode is None or (mode.strip().lower() not in CODEC_MODES and mode.strip().lower() != "auto"):
        print()
        info("Modes: b64e b64d b64ue b64ud urle urld hexe hexd auto")
        mode = prompt("mode [Enter=auto]").lower() or "auto"

    mode = mode.strip().lower()
    if mode == "auto":
        used, out = _auto_codec(s)
    elif mode in CODEC_MODES:
        used = mode
        try:
            out = CODEC_MODES[mode][1](s)
        except (binascii.Error, ValueError, UnicodeError) as e:
            fail(f"Decode failed: {e}")
            return None
    else:
        fail(f"Unknown mode '{mode}'")
        return None

    name = dict((k, v[0]) for k, v in CODEC_MODES.items()).get(used, "auto")
    kv("Mode", name, MAGENTA)
    kv("Input", s[:120] + ("..." if len(s) > 120 else ""), WHITE)
    print()
    ok("Output:")
    print(f"  {GREEN}{clean_text(out)}{RESET}")
    ok("Done")
    return {"mode": used, "input": s, "output": out}
