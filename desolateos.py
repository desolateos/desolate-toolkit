#!/usr/bin/env python3

import argparse
import sys

from desolateos_pkg import __version__
from desolateos_pkg.crypto_tools import (
    codec_utils,
    hash_calculator,
    hash_identifier,
    jwt_decode,
    password_strength,
)
from desolateos_pkg.discord_tools import (
    discord_bot_invite,
    discord_invite,
    discord_user,
    discord_webhook_info,
)
from desolateos_pkg.github_tools import (
    github_email,
    github_repo,
    github_repo_emails,
    github_user,
)
from desolateos_pkg.hash_cracker import hash_crack, hash_crack_menu
from desolateos_pkg.identity_tools import (
    email_recon,
    osint_directory,
    phone_analyze,
    username_hunt,
)
from desolateos_pkg.network_tools import (
    dns_lookup,
    http_headers,
    ip_lookup,
    subdomain_finder,
    whois_lookup,
)
from desolateos_pkg.osint_extra import (
    breach_lookup,
    gender_guess,
    hunter_verify,
    instagram_lookup,
    phone_validate_api,
    stealer_check,
)
from desolateos_pkg.pentest_tools import (
    cidr_calculator,
    dnsbl_check,
    mac_vendor_lookup,
    ping_host,
    ping_sweep,
    port_scan,
    reverse_ip_lookup,
    traceroute,
)
from desolateos_pkg.ui import (
    CRIMSON_PINK,
    PINK,
    RESET,
    SAKURA,
    clear_screen,
    fail,
    pause,
    print_banner,
    print_category_menu,
    print_credits,
    print_main_menu,
    print_sub_banner,
    prompt,
)
from desolateos_pkg.utils import offer_save


def _port_scan_menu(host):
    spec = prompt("Port spec [Enter=top | top, web, db, all, 1-1024, 22,80,443]") or "top"
    grab = prompt("Grab service banners? (y/N)").lower().startswith("y")
    return port_scan(host, spec, grab_banner=grab)


def _ping_menu(host):
    raw = prompt("Ping count [Enter=4]")
    try:
        count = int(raw) if raw else 4
    except ValueError:
        count = 4
    return ping_host(host, count)

MENU_MAP = {
    "1": ("Discord Invite Inspector", "Analyze a public discord.gg invite link or code", "Invite code or URL", discord_invite, "discord_invite"),
    "2": ("Discord User ID Lookup", "Decode snowflake creation date + public profile info", "Discord User ID (snowflake)", discord_user, "discord_user"),
    "3": ("Discord Bot Invite URL", "Inspect public bot app metadata & generate OAuth2 links", "Bot / Application ID", discord_bot_invite, "discord_bot"),
    "4": ("Discord Webhook Info (Read-Only)", "Inspect webhook metadata without sending or deleting", "Webhook URL", discord_webhook_info, "discord_webhook"),
    "5": ("GitHub Real Email Finder", "Find the real email behind a GitHub username or repo URL", "GitHub username or repo URL", github_email, "github_email"),
    "6": ("GitHub Repo Commit Emails", "Extract real author/committer emails from repo commit history", "owner/repo or GitHub URL", github_repo_emails, "github_repo_emails"),
    "7": ("GitHub Profile Recon", "Fetch full GitHub profile & linked social accounts", "GitHub username", github_user, "github_user"),
    "8": ("GitHub Repo Analyzer", "Inspect repository stats, languages, contributors & releases", "owner/repo or GitHub URL", github_repo, "github_repo"),
    "9": ("IP / Domain Geo & ASN", "Geolocate IP/domain, ISP, ASN, reverse DNS & VPN/hosting flags", "IP address or domain", ip_lookup, "ip"),
    "10": ("DNS Records Lookup (DoH)", "Query A, AAAA, MX, NS, TXT, CNAME, SOA, CAA & DMARC records", "Domain name", dns_lookup, "dns"),
    "11": ("RDAP / WHOIS Domain Info", "Query official RDAP registration, registrar & nameservers", "Domain name", whois_lookup, "whois"),
    "12": ("Subdomain Finder (CT Logs)", "Passive subdomain discovery via Certificate Transparency logs", "Domain name", subdomain_finder, "subdomains"),
    "13": ("HTTP Headers & SSL Inspector", "Inspect redirects, tech stack, security headers & SSL cert", "URL or domain", http_headers, "headers"),
    "14": ("My Public IP Info", "Inspect your own public IP, ISP, ASN & geolocation", None, lambda: ip_lookup(""), "my_ip"),
    "15": ("Email Recon & MX/Gravatar", "Check syntax, disposable domain, MX/SPF/DMARC, Gravatar & GitHub commits", "Email address", email_recon, "email"),
    "16": ("Username Hunter (20+ sites)", "Check username across 20 public platforms with anti-bot detection", "Username", username_hunt, "username"),
    "17": ("Phone Number Analyzer", "Offline country code, E.164 & format validation (no API key needed)", "Phone number (e.g. +14155552671)", phone_analyze, "phone"),
    "18": ("OSINT Web Directory", "Curated list of public OSINT websites & investigation resources", None, osint_directory, None),
    "19": ("Leak / Breach Check", "Search leakcheck.io public breach DB by email or username", "Email or username", breach_lookup, "breach"),
    "20": ("Stealer Log Check", "Check if YOUR email appears in public infostealer logs (Hudson Rock)", "Your email address", stealer_check, "stealer"),
    "21": ("Instagram Profile", "Public Instagram profile recon (no login required)", "Instagram username", instagram_lookup, "instagram"),
    "22": ("Genderize Name>Gender", "Predict gender from first/full name via genderize.io", "Name or full name", gender_guess, "genderize"),
    "23": ("Hunter Email Verify*", "MX/SMTP/disposable check via Hunter.io (needs HUNTER_API_KEY)", "Email address", hunter_verify, "hunter"),
    "24": ("NumLookup Phone*", "Live carrier/line-type validation via numlookupapi (needs NUMLOOKUP_API_KEY)", "Phone number", phone_validate_api, "numlookup"),
    "25": ("TCP Port Scanner", "Connect-scan ports on host/IP with service names & banners", "Host or IP", _port_scan_menu, "portscan"),
    "26": ("Ping / Host Check", "ICMP ping latency & packet loss test", "Host or IP", _ping_menu, "ping"),
    "27": ("Ping Sweep (CIDR)", "Discover live hosts in an IPv4 CIDR range", "CIDR (e.g. 192.168.1.0/24)", ping_sweep, "pingsweep"),
    "28": ("Traceroute", "Trace network path to host (tracert/tracepath)", "Host or IP", traceroute, "traceroute"),
    "29": ("Reverse IP Lookup", "Find domains hosted on the same IP (passive DNS)", "IP or domain", reverse_ip_lookup, "reverseip"),
    "30": ("DNSBL / IP Reputation", "Check IP against public DNS-based blacklists", "IPv4 address", dnsbl_check, "dnsbl"),
    "31": ("MAC Vendor Lookup", "Resolve MAC address OUI prefix to manufacturer", "MAC address (aa:bb:cc:dd:ee:ff)", mac_vendor_lookup, "mac"),
    "32": ("CIDR Calculator", "Network/broadcast/netmask/usable hosts for a CIDR block", "CIDR (e.g. 10.0.0.0/24)", cidr_calculator, "cidr"),
    "33": ("Hash Identifier", "Identify hash/encoding type from string pattern", "Hash or encoded string", hash_identifier, "hashid"),
    "34": ("Password Strength", "Heuristic strength, entropy & crack-time analysis", "Password to test", password_strength, "passwd"),
    "35": ("JWT Decoder", "Decode JWT header/payload locally & check expiry", "JWT token", jwt_decode, "jwt"),
    "36": ("Hash Calculator", "MD5/SHA-family digests of text or file", None, hash_calculator, "hashcalc"),
    "37": ("Codec Utils B64/URL", "Base64 / Base64URL / URL / Hex encode-decode", None, codec_utils, "codec"),
    "38": ("Hash Cracker", "Dictionary/brute/mask attack on MD5/SHA/bcrypt hashes", "Hash to crack", hash_crack_menu, "crack"),
}

MENU_LABELS = {
    "1": "Discord Invite Inspect.",
    "2": "Discord User ID Lookup",
    "3": "Bot Invite URL Gen",
    "4": "Webhook Info (RO)",
    "5": "GitHub Email Finder",
    "6": "GitHub Commit Emails",
    "7": "GitHub Profile Recon",
    "8": "GitHub Repo Analyzer",
    "9": "IP / Domain Geo & ASN",
    "10": "DNS Records (DoH)",
    "11": "RDAP / WHOIS Info",
    "12": "Subdomain Finder (CT)",
    "13": "HTTP Headers & SSL",
    "14": "My Public IP Info",
    "15": "Email Recon & MX/SPF",
    "16": "Username Hunter (20+)",
    "17": "Phone Number Analyzer",
    "18": "OSINT Web Directory",
    "19": "Leak / Breach Check",
    "20": "Stealer Log Check",
    "21": "Instagram Profile",
    "22": "Genderize Name>Gender",
    "23": "Hunter Email Verify*",
    "24": "NumLookup Phone*",
    "25": "TCP Port Scanner",
    "26": "Ping / Host Check",
    "27": "Ping Sweep (CIDR)",
    "28": "Traceroute",
    "29": "Reverse IP Lookup",
    "30": "DNSBL / IP Reputation",
    "31": "MAC Vendor Lookup",
    "32": "CIDR Calculator",
    "33": "Hash Identifier",
    "34": "Password Strength",
    "35": "JWT Decoder",
    "36": "Hash Calculator",
    "37": "Codec Utils B64/URL",
    "38": "Hash Cracker",
}

CATEGORIES = {
    "1": {
        "title": "OSINT TOOLS",
        "desc": "Public profile, network and identity intelligence",
        "sections": [
            ("DISCORD OSINT", ["1", "2", "3", "4"]),
            ("GITHUB OSINT", ["5", "6", "7", "8"]),
            ("NETWORK & WEB OSINT", ["9", "10", "11", "12", "13", "14", "29", "30"]),
            ("IDENTITY & CONTACT OSINT", ["15", "16", "17", "18", "19", "20", "21", "22", "23", "24"]),
        ],
    },
    "2": {
        "title": "PENTEST & CRYPTO",
        "desc": "Host recon, network probing and hash/crypto analysis",
        "sections": [
            ("PENTEST & RECON", ["25", "26", "27", "28", "31", "32"]),
            ("CRYPTO & ANALYSIS", ["33", "34", "35", "36", "37", "38"]),
        ],
    },
}


def _build_category(cat):
    index, numbering = {}, 0
    sections = []
    for title, tool_ids in cat["sections"]:
        items = []
        for tool_id in tool_ids:
            numbering += 1
            index[numbering] = tool_id
            items.append((f"{numbering:02d}", MENU_LABELS[tool_id]))
        sections.append((title, items))
    return sections, index


def _run_tool(tool_id):
    title, desc, input_label, fn, save_prefix = MENU_MAP[tool_id]
    print_sub_banner(title, desc)

    if input_label is None:
        result = fn()
    else:
        val = prompt(input_label)
        if not val:
            fail("No input provided")
            return
        result = fn(val)

    if result is not None and save_prefix:
        offer_save(save_prefix, result)


def _category_loop(cat):
    sections, index = _build_category(cat)
    max_num = len(index)
    while True:
        clear_screen()
        print_banner()
        print(f"  {SAKURA}{cat['desc']}{RESET}")
        print_category_menu(cat["title"], sections)
        raw = prompt(f"select [01-{max_num:02d} / 00]").lstrip("0") or "0"
        if raw.lower() in ("0", "q", "back", "b"):
            return
        try:
            num = int(raw)
        except ValueError:
            num = -1
        tool_id = index.get(num)
        if not tool_id:
            fail(f"Unknown option '{raw}'. Pick 01-{max_num:02d} or 00.")
            pause()
            continue
        _run_tool(tool_id)
        pause()


def interactive_loop():
    while True:
        clear_screen()
        print_banner()
        print_main_menu()

        choice = prompt("select [1-3 / C]").strip()
        low = choice.lower()
        if low == "c":
            print_credits()
            pause()
            continue
        if low in ("3", "0", "q", "quit", "exit"):
            print(f"\n  {PINK}[*]{RESET} Bye! ♡ Tool by @desolateos\n")
            return

        cat = CATEGORIES.get(choice)
        if not cat:
            fail(f"Unknown option '{choice}'. Pick 1-3 or C.")
            pause()
            continue

        _category_loop(cat)

CLI_HANDLERS = {
    "discord-invite": ("code", "inspect a public Discord invite code or URL", discord_invite),
    "discord-user": ("user_id", "decode Discord user ID (snowflake) + public profile", discord_user),
    "discord-bot": ("bot_id", "inspect public Discord bot & generate OAuth2 invite links", discord_bot_invite),
    "discord-webhook": ("url", "read-only Discord webhook metadata check", discord_webhook_info),
    "github-email": ("target", "find the real email behind a GitHub username or repo URL", github_email),
    "github-emails": ("repo", "extract real author/committer emails from a GitHub repo", github_repo_emails),
    "github-user": ("username", "GitHub profile & linked social accounts recon", github_user),
    "github-repo": ("repo", "analyze a public GitHub repository", github_repo),
    "ip": ("target", "IP or domain geolocation, ASN, ISP & proxy/hosting flags", ip_lookup),
    "dns": ("domain", "full DNS records lookup via DNS-over-HTTPS", dns_lookup),
    "whois": ("domain", "RDAP / WHOIS domain registration lookup", whois_lookup),
    "subdomains": ("domain", "passive subdomain discovery via Certificate Transparency logs", subdomain_finder),
    "headers": ("url", "HTTP headers, redirect chain, security audit & SSL certificate", http_headers),
    "email": ("email", "email recon: syntax, MX/SPF/DMARC, Gravatar & GitHub commits", email_recon),
    "username": ("username", "search username across 20 public platforms", username_hunt),
    "phone": ("number", "offline international phone number analyzer", phone_analyze),
    "breach": ("query", "search leakcheck.io public breach DB by email/username", breach_lookup),
    "stealer": ("email", "check email against public infostealer logs (Hudson Rock)", stealer_check),
    "instagram": ("username", "public Instagram profile recon", instagram_lookup),
    "genderize": ("name", "predict gender from name via genderize.io", gender_guess),
    "hunter": ("email", "Hunter.io email verification (needs HUNTER_API_KEY)", hunter_verify),
    "numlookup": ("number", "numlookupapi phone validation (needs NUMLOOKUP_API_KEY)", phone_validate_api),
    "ping": ("target", "ICMP ping latency/loss test", ping_host),
    "pingsweep": ("cidr", "discover live hosts in an IPv4 CIDR range", ping_sweep),
    "traceroute": ("target", "trace route to host", traceroute),
    "reverseip": ("target", "reverse IP lookup — domains on same IP", reverse_ip_lookup),
    "dnsbl": ("ip", "check IP against public DNS blacklists", dnsbl_check),
    "mac": ("mac", "MAC address OUI vendor lookup", mac_vendor_lookup),
    "cidr": ("cidr", "CIDR network calculator", cidr_calculator),
    "hashid": ("hash", "identify hash type from pattern", hash_identifier),
    "passwd": ("password", "password strength & entropy analysis", password_strength),
    "jwt": ("token", "decode JWT header/payload & check expiry", jwt_decode),
}


def build_parser():
    p = argparse.ArgumentParser(
        prog="desolateos",
        description="desolateos v2 — console OSINT & public reconnaissance toolkit by @desolateos",
        epilog="Run without arguments to launch the interactive colored menu.",
    )
    p.add_argument("-v", "--version", action="version", version=f"desolateos {__version__} by @desolateos")
    sub = p.add_subparsers(dest="cmd")

    for name, (arg_name, help_text, _) in CLI_HANDLERS.items():
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument(arg_name, help=help_text)

    sub.add_parser("myip", help="show your own public IP & geolocation")
    sub.add_parser("links", help="show curated OSINT web directory")

    sp = sub.add_parser(
        "portscan",
        help="TCP port scan — spec: top|web|db|all|1-1024|22,80,443 (default top)",
    )
    sp.add_argument("target", help="host or IP to scan")
    sp.add_argument("ports", nargs="?", default="top", help="port spec (default: top)")

    sp = sub.add_parser("hashcalc", help="compute MD5/SHA digests of text or a file")
    sp.add_argument("source", nargs="?", help="text string or path to file")

    sp = sub.add_parser("codec", help="base64/url/hex encode-decode (mode: b64e b64d b64ue b64ud urle urld hexe hexd auto)")
    sp.add_argument("text", nargs="?", help="text to convert")
    sp.add_argument("mode", nargs="?", default="auto", help="codec mode (default: auto)")

    sp = sub.add_parser(
        "crack",
        help="crack a hash — dict/brute/mask attack (MD5/SHA/NTLM/CRC32/$1$/$5$/$6$/bcrypt)",
    )
    sp.add_argument("hash", help="target hash (hex digest, $1$/$5$/$6$ crypt or $2*$ bcrypt string)")
    sp.add_argument(
        "--algo",
        help="force algorithm: md5 sha1 sha224 sha256 sha384 sha512 sha3_256 sha3_512 "
             "blake2s blake2b crc32 ntlm md5crypt sha256crypt sha512crypt bcrypt",
    )
    sp.add_argument("--mode", default="auto", choices=["auto", "dict", "brute", "mask"])
    sp.add_argument("--wordlist", help="path to wordlist file (dict mode; .txt or .gz)")
    sp.add_argument("--mask", help="mask pattern, e.g. ?l?l?l?d?d?d?d or pass?d?d")
    sp.add_argument("--maxlen", type=int, default=5, help="brute force max length (default 5)")
    sp.add_argument("--charset", default="?l?d", help="brute charset preset/literal (default ?l?d)")
    sp.add_argument("--rules", action="store_true", help="apply mutation rules to wordlist")
    sp.add_argument("--jobs", type=int, default=None, help="worker processes (default: CPU count, max 32)")
    sp.add_argument("--yes", action="store_true", help="skip confirmation prompt")
    return p


def main():
    if len(sys.argv) == 1:
        try:
            interactive_loop()
        except KeyboardInterrupt:
            print(f"\n  {CRIMSON_PINK}[!]{RESET} Interrupted.")
        return

    parser = build_parser()
    args = parser.parse_args()

    if not args.cmd:
        parser.print_help()
        return

    print_banner()
    try:
        if args.cmd == "myip":
            ip_lookup("")
        elif args.cmd == "links":
            osint_directory()
        elif args.cmd == "portscan":
            port_scan(args.target, args.ports)
        elif args.cmd == "hashcalc":
            hash_calculator(args.source)
        elif args.cmd == "codec":
            codec_utils(args.text, args.mode)
        elif args.cmd == "crack":
            hash_crack(
                args.hash, algo=args.algo, mode=args.mode, wordlist=args.wordlist,
                mask=args.mask, charset=args.charset, maxlen=args.maxlen,
                rules=args.rules, confirm=not args.yes, workers=args.jobs,
            )
        elif args.cmd in CLI_HANDLERS:
            arg_name, _, fn = CLI_HANDLERS[args.cmd]
            fn(getattr(args, arg_name))
    except KeyboardInterrupt:
        print(f"\n  {CRIMSON_PINK}[!]{RESET} Interrupted.")


if __name__ == "__main__":
    main()
