import hashlib
import os
import re

from .github_tools import _is_noreply
from .network_tools import doh_query
from .ui import (
    BLUE,
    BOLD,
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
    section,
    warn,
)
from .utils import GITHUB_API, github_headers, http_get, is_valid_email_syntax, pretty_date, safe_text

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "temp-mail.org", "yopmail.com", "sharklasers.com", "throwaway.email",
    "getnada.com", "mohmal.com", "dispostable.com", "maildrop.cc",
    "trashmail.com", "fakeinbox.com", "emailondeck.com", "mintemail.com",
    "tempmailo.com", "burnermail.io", "mailnesia.com", "inboxbear.com",
}

USERNAME_PLATFORMS = [
    ("GitHub", "https://github.com/{}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("Reddit", "https://www.reddit.com/user/{}"),
    ("Telegram", "https://t.me/{}"),
    ("X / Twitter", "https://x.com/{}"),
    ("Instagram", "https://www.instagram.com/{}/"),
    ("TikTok", "https://www.tiktok.com/@{}"),
    ("YouTube", "https://www.youtube.com/@{}"),
    ("Twitch", "https://www.twitch.tv/{}"),
    ("Steam", "https://steamcommunity.com/id/{}/"),
    ("VK", "https://vk.com/{}"),
    ("SoundCloud", "https://soundcloud.com/{}"),
    ("Medium", "https://medium.com/@{}"),
    ("Dev.to", "https://dev.to/{}"),
    ("Pinterest", "https://www.pinterest.com/{}/"),
    ("Pastebin", "https://pastebin.com/u/{}"),
    ("Keybase", "https://keybase.io/{}"),
    ("Linktree", "https://linktr.ee/{}"),
    ("Patreon", "https://www.patreon.com/{}"),
    ("PyPI", "https://pypi.org/user/{}/"),
]

CALLING_CODES = sorted([
    ("+7", "Russia / Kazakhstan"),
    ("+380", "Ukraine"),
    ("+375", "Belarus"),
    ("+373", "Moldova"),
    ("+374", "Armenia"),
    ("+995", "Georgia"),
    ("+994", "Azerbaijan"),
    ("+998", "Uzbekistan"),
    ("+996", "Kyrgyzstan"),
    ("+992", "Tajikistan"),
    ("+1", "USA / Canada / NANP"),
    ("+44", "United Kingdom"),
    ("+49", "Germany"),
    ("+33", "France"),
    ("+39", "Italy"),
    ("+34", "Spain"),
    ("+48", "Poland"),
    ("+31", "Netherlands"),
    ("+32", "Belgium"),
    ("+41", "Switzerland"),
    ("+43", "Austria"),
    ("+46", "Sweden"),
    ("+47", "Norway"),
    ("+45", "Denmark"),
    ("+358", "Finland"),
    ("+351", "Portugal"),
    ("+353", "Ireland"),
    ("+420", "Czech Republic"),
    ("+421", "Slovakia"),
    ("+36", "Hungary"),
    ("+40", "Romania"),
    ("+359", "Bulgaria"),
    ("+30", "Greece"),
    ("+90", "Turkey"),
    ("+972", "Israel"),
    ("+971", "UAE"),
    ("+966", "Saudi Arabia"),
    ("+98", "Iran"),
    ("+91", "India"),
    ("+92", "Pakistan"),
    ("+86", "China"),
    ("+81", "Japan"),
    ("+82", "South Korea"),
    ("+886", "Taiwan"),
    ("+852", "Hong Kong"),
    ("+65", "Singapore"),
    ("+66", "Thailand"),
    ("+84", "Vietnam"),
    ("+62", "Indonesia"),
    ("+60", "Malaysia"),
    ("+63", "Philippines"),
    ("+61", "Australia"),
    ("+64", "New Zealand"),
    ("+55", "Brazil"),
    ("+52", "Mexico"),
    ("+54", "Argentina"),
    ("+56", "Chile"),
    ("+57", "Colombia"),
    ("+27", "South Africa"),
    ("+20", "Egypt"),
    ("+234", "Nigeria"),
], key=lambda x: -len(x[0]))


def email_recon(email):
    addr = email.strip().lower()
    section(f"Email Recon: {addr}")

    if not is_valid_email_syntax(addr):
        fail("Invalid email syntax")
        return None

    local, domain = addr.split("@", 1)
    is_disposable = domain in DISPOSABLE_DOMAINS
    result = {
        "email": addr,
        "domain": domain,
        "valid_syntax": True,
        "disposable": is_disposable,
        "mx_records": [],
        "spf": None,
        "dmarc": None,
        "gravatar": None,
        "github_commits": [],
        "hibp": None,
    }

    kv("Syntax Valid", "YES", GREEN)
    kv("Domain", domain, CYAN)
    kv("Disposable Provider", "YES (temp mail)" if is_disposable else "No", YELLOW if is_disposable else WHITE)

    mx = doh_query(domain, "MX")
    result["mx_records"] = mx
    kv("MX Records", f"{len(mx)} found ({mx[0]})" if mx else "NONE (cannot receive mail)", GREEN if mx else RED)

    txt = doh_query(domain, "TXT")
    spf = [t for t in txt if "v=spf1" in t.lower()]
    if spf:
        result["spf"] = spf[0]
        kv("SPF Record", spf[0][:90], CYAN)

    dmarc = doh_query(f"_dmarc.{domain}", "TXT")
    if dmarc:
        result["dmarc"] = dmarc[0]
        kv("DMARC Policy", dmarc[0][:90], CYAN)

    md5 = hashlib.md5(addr.encode()).hexdigest()
    try:
        gr = http_get(f"https://www.gravatar.com/avatar/{md5}?d=404&s=200", timeout=10)
        if gr.status_code == 200:
            g_info = {"exists": True, "avatar_url": f"https://www.gravatar.com/avatar/{md5}?s=512"}
            try:
                gp = http_get(f"https://www.gravatar.com/{md5}.json", timeout=10)
                if gp.status_code == 200:
                    entry = (gp.json().get("entry") or [{}])[0]
                    g_info["display_name"] = entry.get("displayName")
                    g_info["profile_url"] = entry.get("profileUrl")
                    g_info["about"] = entry.get("aboutMe")
                    g_info["location"] = entry.get("currentLocation")
                    g_info["accounts"] = [a.get("url") for a in (entry.get("accounts") or []) if a.get("url")]
            except Exception:
                pass
            result["gravatar"] = g_info
            ok(f"Gravatar found: {g_info['avatar_url']}")
            if g_info.get("display_name"):
                kv("Gravatar Name", g_info["display_name"], MAGENTA)
            if g_info.get("location"):
                kv("Gravatar Location", g_info["location"])
            if g_info.get("accounts"):
                for acc_url in g_info["accounts"][:6]:
                    print(f"  {CYAN}[*]{RESET} Linked account: {WHITE}{clean_text(acc_url)}{RESET}")
        else:
            warn("No Gravatar profile registered on this email")
    except Exception:
        warn("Gravatar check failed")

    info("Searching public GitHub commits referencing this email...")
    try:
        r = http_get(
            f"{GITHUB_API}/search/commits",
            params={"q": f"author-email:{addr}", "per_page": 15},
            headers=github_headers(),
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            total = data.get("total_count", 0)
            items = data.get("items") or []
            if items:
                seen_logins = set()
                ok(f"GitHub returned {total} public commit(s) for this email:")
                for it in items[:10]:
                    repo = safe_text((it.get("repository") or {}).get("full_name", "?"), 120)
                    login = safe_text((it.get("author") or {}).get("login"), 60)
                    c_author = (it.get("commit") or {}).get("author") or {}
                    c_name = safe_text(c_author.get("name", "?"), 80)
                    c_date = pretty_date(c_author.get("date", ""))
                    if login:
                        seen_logins.add(login)
                    result["github_commits"].append({
                        "repo": repo, "login": login, "name": c_name, "date": c_date
                    })
                    print(f"  {GREEN}[+]{RESET} {clean_text(repo):<35} by {MAGENTA}{clean_text(login or c_name)}{RESET} {GREY}({c_date}){RESET}")
                if seen_logins:
                    result["github_logins"] = sorted(seen_logins)
                    kv("Linked GitHub", ", ".join(f"@{u}" for u in sorted(seen_logins)), GREEN)
            else:
                warn("No public GitHub commits matched this email")
        elif r.status_code in (403, 422):
            warn(f"GitHub commit search unavailable (HTTP {r.status_code})")
    except Exception as e:
        warn(f"GitHub search failed: {type(e).__name__}")

    hibp_key = os.environ.get("HIBP_API_KEY", "").strip()
    if hibp_key:
        try:
            hr = http_get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{addr}?truncateResponse=false",
                headers={"hibp-api-key": hibp_key, "User-Agent": "desolateos-osint"},
                timeout=12,
            )
            if hr.status_code == 200:
                breaches = [b.get("Name") for b in hr.json()]
                result["hibp"] = breaches
                warn(f"HIBP: found in {len(breaches)} breach(es): {', '.join(breaches[:10])}")
            elif hr.status_code == 404:
                result["hibp"] = []
                ok("HIBP: no known breaches found")
        except Exception:
            pass
    else:
        info("Tip: set HIBP_API_KEY env var to enable official Have I Been Pwned breach check.")

    ok("Done")
    return result


def username_hunt(username):
    u = username.strip().lstrip("@")
    section(f"Username Hunter (20 platforms): {safe_text(u, 60)}")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", u):
        fail("Invalid username (letters, digits, dot, underscore, hyphen only)")
        return None

    found = []
    manual = []
    not_found = []

    info(f"Probing {len(USERNAME_PLATFORMS)} platforms...")
    print()

    for name, tpl in USERNAME_PLATFORMS:
        url = tpl.format(u)
        try:
            r = http_get(
                url,
                timeout=8,
                allow_redirects=True,
                headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
            )
            code = r.status_code
        except Exception:
            code = None

        if code == 200:
            final_url = r.url.rstrip("/").lower()
            if any(bad in final_url for bad in ("/login", "/signup", "/404", "/not-found")):
                print(f"  {GREY}[-] {name:<13} not found (redirected){RESET}")
                not_found.append({"platform": name, "url": url})
            else:
                print(f"  {GREEN}[+] {name:<13}{RESET} {WHITE}{url}{RESET}")
                found.append({"platform": name, "url": url})
        elif code in (403, 429, 503, 999):
            print(f"  {YELLOW}[~] {name:<13}{RESET} anti-bot/rate-limit — check manually: {GREY}{url}{RESET}")
            manual.append({"platform": name, "url": url, "status": code})
        elif code is None:
            print(f"  {GREY}[-] {name:<13} timeout / connection error{RESET}")
            manual.append({"platform": name, "url": url, "status": "timeout"})
        else:
            print(f"  {GREY}[-] {name:<13} HTTP {code}{RESET}")
            not_found.append({"platform": name, "url": url, "status": code})

    print()
    if manual:
        warn(f"{len(manual)} site(s) require manual verification due to anti-bot protection.")
    ok(f"Done — {len(found)} direct hit(s) found")
    return {"username": u, "found": found, "manual_check": manual, "not_found_count": len(not_found)}


def phone_analyze(raw_number):
    raw = raw_number.strip()
    section(f"Phone Number Analyzer: {raw}")
    if not raw:
        fail("Empty phone number")
        return None

    has_plus = raw.startswith("+")
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 7 or len(digits) > 15:
        fail("Phone number must contain between 7 and 15 digits")
        return None

    country = "Unknown"
    calling_code = None
    national = digits
    e164 = f"+{digits}" if has_plus else None

    if has_plus:
        for code, cname in CALLING_CODES:
            c_digits = code[1:]
            if digits.startswith(c_digits):
                calling_code = code
                country = cname
                national = digits[len(c_digits):]
                e164 = f"+{digits}"
                break

    valid_len = 10 <= len(digits) <= 15 if has_plus else 7 <= len(digits) <= 15
    result = {
        "input": raw,
        "e164": e164 or f"+{digits} (assumed)",
        "digits_count": len(digits),
        "calling_code": calling_code,
        "country": country,
        "national_number": national,
        "plausible_length": valid_len,
        "engine": "builtin",
    }

    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone as pn_tz

        parsed = phonenumbers.parse(raw if has_plus else f"+{digits}", None)
        if phonenumbers.is_possible_number(parsed):
            result["engine"] = "libphonenumber"
            result["is_valid"] = phonenumbers.is_valid_number(parsed)
            result["country"] = geocoder.description_for_number(parsed, "en") or country
            result["carrier"] = carrier.name_for_number(parsed, "en") or "N/A"
            result["timezones"] = list(pn_tz.time_zones_for_number(parsed))
            num_type_map = {
                phonenumbers.PhoneNumberType.MOBILE: "Mobile",
                phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed Line",
                phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed / Mobile",
                phonenumbers.PhoneNumberType.TOLL_FREE: "Toll Free",
                phonenumbers.PhoneNumberType.VOIP: "VoIP",
                phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            }
            result["line_type"] = num_type_map.get(phonenumbers.number_type(parsed), "Other")
            result["international_format"] = phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
            )
            e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            result["e164"] = e164
    except ImportError:
        pass
    except Exception:
        pass

    kv("E.164 Format", result["e164"], MAGENTA)
    if result.get("international_format"):
        kv("International", result["international_format"])
    kv("Country / Region", result["country"], GREEN)
    if calling_code:
        kv("Calling Code", calling_code)
    kv("National Part", national)
    kv("Digit Length", f"{len(digits)} ({'plausible' if valid_len else 'unusual'})", CYAN if valid_len else YELLOW)
    if result.get("line_type"):
        kv("Line Type", result["line_type"])
    if result.get("carrier"):
        kv("Carrier", result["carrier"])
    if result.get("timezones"):
        kv("Timezones", ", ".join(result["timezones"][:3]))

    if not has_plus:
        warn("Tip: include leading '+' (e.g. +79991234567 or +14155552671) for exact country detection.")

    ok("Done")
    return result


def osint_directory():
    section("Public OSINT Web Directory")

    categories = [
        ("Email & Account Investigation", [
            ("Epieos", "https://epieos.com", "Public email/phone account footprint"),
            ("Have I Been Pwned", "https://haveibeenpwned.com", "Check breach exposure"),
            ("Gravatar", "https://gravatar.com", "Email hash avatar & profile lookup"),
            ("MXToolbox", "https://mxtoolbox.com", "MX, SPF, DMARC & blacklist checks"),
        ]),
        ("Username & Social Search", [
            ("WhatsMyName", "https://whatsmyname.app", "Community username lookup across platforms"),
            ("Instant Username", "https://instantusername.com", "Fast multi-platform availability check"),
            ("Namechk", "https://namechk.com", "Username & domain availability"),
        ]),
        ("Domain, IP & Network Analysis", [
            ("crt.sh", "https://crt.sh", "Certificate Transparency subdomain search"),
            ("Shodan", "https://www.shodan.io", "Public internet-facing host search"),
            ("Censys", "https://search.censys.io", "Certificate & host search engine"),
            ("URLScan.io", "https://urlscan.io", "Website sandbox, DOM & request history"),
            ("VirusTotal", "https://www.virustotal.com", "Domain/IP/file reputation & passive DNS"),
            ("BGPView", "https://bgpview.io", "ASN, IP prefixes & routing info"),
        ]),
        ("Web Archives & Verification", [
            ("Wayback Machine", "https://web.archive.org", "Historical website snapshots"),
            ("Archive.today", "https://archive.ph", "On-demand page archiving"),
            ("ExifTool / FotoForensics", "https://fotoforensics.com", "Image metadata & forensic analysis"),
        ]),
        ("Breach & Leak Data", [
            ("LeakCheck", "https://leakcheck.io", "Public breach database search"),
            ("DeHashed", "https://dehashed.com", "Breach data search engine"),
            ("Snusbase", "https://snusbase.com", "Breach & leak data search"),
            ("Hudson Rock", "https://cavalier.hudsonrock.com", "Infostealer log intelligence"),
        ]),
        ("Face & Image Search", [
            ("Pimeyes", "https://pimeyes.com/en", "Facial recognition search engine"),
            ("Yandex Images", "https://yandex.com/images", "Reverse image search"),
            ("FaceCheck.id", "https://facecheck.id", "Face search across the web"),
        ]),
        ("Person & Public Records", [
            ("Whitepages", "https://www.whitepages.com", "US people & contact search"),
            ("TruePeopleSearch", "https://www.truepeoplesearch.com", "US public records search"),
            ("WebMii", "https://webmii.com", "People search engine"),
            ("IDCrawl", "https://www.idcrawl.com", "Identity & public records"),
        ]),
        ("OSINT Frameworks & Tools", [
            ("OSINT Framework", "https://osintframework.com", "Curated OSINT tool tree"),
            ("Maltego", "https://www.maltego.com", "Graph link-analysis platform"),
            ("SpiderFoot", "https://www.spiderfoot.net", "Automated OSINT scanner"),
            ("Recon-ng", "https://github.com/lanmaster53/recon-ng", "Web reconnaissance framework"),
        ]),
    ]

    for title, items in categories:
        print(f"  {BOLD}{BLUE}[ {title} ]{RESET}")
        for name, url, desc in items:
            print(f"  {GREEN}•{RESET} {WHITE}{name:<24}{RESET} {CYAN}{url:<30}{RESET} {GREY}{desc}{RESET}")
        print()

    return {"categories": len(categories)}
