#!/usr/bin/env python3

import contextlib
import io
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from desolateos_pkg.crypto_tools import (
    codec_utils, hash_calculator, hash_identifier, jwt_decode, password_strength,
)
from desolateos_pkg.discord_tools import (
    discord_bot_invite, discord_invite, discord_user, discord_webhook_info,
)
from desolateos_pkg.github_tools import (
    github_email, github_repo, github_repo_emails, github_user,
)
from desolateos_pkg.hash_cracker import hash_crack
from desolateos_pkg.identity_tools import (
    email_recon, osint_directory, phone_analyze, username_hunt,
)
from desolateos_pkg.network_tools import (
    dns_lookup, http_headers, ip_lookup, subdomain_finder, whois_lookup,
)
from desolateos_pkg.osint_extra import (
    breach_lookup, gender_guess, hunter_verify, instagram_lookup,
    phone_validate_api, stealer_check,
)
from desolateos_pkg.pentest_tools import (
    cidr_calculator, dnsbl_check, mac_vendor_lookup, ping_host, ping_sweep,
    port_scan, reverse_ip_lookup, traceroute,
)

SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE4MDAwMDAwMDB9."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
)

TESTS = [
    ("01", "discord_invite", discord_invite, ("discord-developers",), False),
    ("02", "discord_user", discord_user, ("94490510688792576",), False),
    ("03", "discord_bot_invite", discord_bot_invite, ("643945264868098049",), False),
    ("04", "discord_webhook_info", discord_webhook_info, ("https://discord.com/api/webhooks/1/invalid",), False),
    ("05", "github_email", github_email, ("torvalds",), False),
    ("06", "github_repo_emails", github_repo_emails, ("torvalds/linux",), False),
    ("07", "github_user", github_user, ("torvalds",), False),
    ("08", "github_repo", github_repo, ("torvalds/linux",), False),
    ("09", "ip_lookup", ip_lookup, ("8.8.8.8",), False),
    ("10", "dns_lookup", dns_lookup, ("example.com",), False),
    ("11", "whois_lookup", whois_lookup, ("example.com",), False),
    ("12", "subdomain_finder", subdomain_finder, ("example.com",), True),
    ("13", "http_headers", http_headers, ("example.com",), False),
    ("14", "myip", lambda: ip_lookup(""), (), False),
    ("15", "email_recon", email_recon, ("someone@gmail.com",), True),
    ("16", "username_hunt", username_hunt, ("desolateos",), True),
    ("17", "phone_analyze", phone_analyze, ("+14155552671",), False),
    ("18", "osint_directory", osint_directory, (), False),
    ("19", "breach_lookup", breach_lookup, ("admin",), False),
    ("20", "stealer_check", stealer_check, ("someone@gmail.com",), False),
    ("21", "instagram_lookup", instagram_lookup, ("instagram",), False),
    ("22", "gender_guess", gender_guess, ("Alex",), False),
    ("23", "hunter_verify", hunter_verify, ("someone@gmail.com",), False),
    ("24", "phone_validate_api", phone_validate_api, ("+14155552671",), False),
    ("25", "port_scan", port_scan, ("127.0.0.1", "top"), False),
    ("26", "ping_host", ping_host, ("127.0.0.1", 2), False),
    ("27", "ping_sweep", ping_sweep, ("127.0.0.0/30",), False),
    ("28", "traceroute", traceroute, ("127.0.0.1",), False),
    ("29", "reverse_ip_lookup", reverse_ip_lookup, ("8.8.8.8",), False),
    ("30", "dnsbl_check", dnsbl_check, ("8.8.8.8",), False),
    ("31", "mac_vendor_lookup", mac_vendor_lookup, ("00:1A:2B:3C:4D:5E",), False),
    ("32", "cidr_calculator", cidr_calculator, ("192.168.1.0/24",), False),
    ("33", "hash_identifier", hash_identifier, ("5f4dcc3b5aa765d61d8327deb882cf99",), False),
    ("34", "password_strength", password_strength, ("Tr0ub4dor&3x",), False),
    ("35", "jwt_decode", jwt_decode, (SAMPLE_JWT,), False),
    ("36", "hash_calculator", hash_calculator, ("test string",), False),
    ("37", "codec_utils", codec_utils, ("aGVsbG8=", "b64d"), False),
    ("38", "hash_crack", lambda: hash_crack("5ebe2294ecd0e0f08eab7690d2a6ee69", confirm=False), (), False),
]


def _needs_key(num):
    return num in ("23", "24") and not (
        os.environ.get("HUNTER_API_KEY") or os.environ.get("NUMLOOKUP_API_KEY")
    )


def main():
    args = sys.argv[1:]
    fast = "--fast" in args
    only = None
    for a in args:
        if a.startswith("--only="):
            only = {x.strip().lower() for x in a.split("=", 1)[1].split(",")}

    print("desolateos selftest — checking all functions\n")
    results = []
    for num, name, fn, fargs, slow in TESTS:
        if fast and slow:
            results.append((num, name, "SKIP (slow)"))
            continue
        if only and not any(k in name.lower() for k in only):
            continue
        if _needs_key(num):
            results.append((num, name, "SKIP (needs API key env var)"))
            continue

        t0 = time.time()
        buf = io.StringIO()
        status, detail = "PASS", ""
        try:
            with contextlib.redirect_stdout(buf):
                out = fn(*fargs)
            detail = "ok" if out is not None else "handled (returned None)"
        except Exception:
            status = "FAIL"
            detail = traceback.format_exc(limit=3).strip().splitlines()[-1]
        dt = time.time() - t0
        results.append((num, name, f"{status} ({dt:.1f}s) — {detail}"))
        print(f"  [{num}] {name:<22} {results[-1][2]}", flush=True)

    print("\n" + "=" * 60)
    fails = [r for r in results if r[2].startswith("FAIL")]
    skips = [r for r in results if r[2].startswith("SKIP")]
    passed = len(results) - len(fails) - len(skips)
    print(f"RESULT: {passed} passed, {len(fails)} failed, {len(skips)} skipped")
    for num, name, msg in fails:
        print(f"  FAIL [{num}] {name}: {msg}")
    for num, name, msg in skips:
        print(f"  SKIP [{num}] {name}: {msg}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
