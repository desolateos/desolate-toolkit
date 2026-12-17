import socket
import ssl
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
    section,
    warn,
)
from .utils import clean_host, describe_error, extract_domain, http_get, safe_text

DNS_TYPES = {
    "A": 1,
    "AAAA": 28,
    "CNAME": 5,
    "MX": 15,
    "NS": 2,
    "TXT": 16,
    "SOA": 6,
    "CAA": 257,
}


def doh_query(name, rtype="A"):
    rtype_num = DNS_TYPES.get(rtype.upper(), 1)
    endpoints = [
        ("https://cloudflare-dns.com/dns-query", {"name": name, "type": rtype_num}),
        ("https://dns.google/resolve", {"name": name, "type": rtype_num}),
    ]
    for url, params in endpoints:
        try:
            r = http_get(url, params=params, headers={"Accept": "application/dns-json"}, timeout=10)
            if r.status_code == 200:
                data = r.json()
                answers = [
                    a.get("data", "").strip('"')
                    for a in (data.get("Answer") or [])
                    if a.get("type") == rtype_num or rtype.upper() == "CNAME"
                ]
                if answers:
                    return answers
        except Exception:
            continue
    return []


def ip_lookup(target=""):
    clean = extract_domain(target) if target else ""
    if target and not clean:
        section(f"IP & ASN Lookup: {safe_text(target, 60)}")
        fail("Invalid IP address or domain name")
        return None
    section(f"IP & ASN Lookup: {clean or 'Self'}")

    try:
        r = http_get(f"https://ipwho.is/{clean}", timeout=12)
        d = r.json()
    except Exception as e:
        fail(f"IP lookup failed: {type(e).__name__}")
        return None

    if not d.get("success", True):
        fail(f"Lookup failed: {safe_text(d.get('message', 'unknown error'), 120)}")
        return None

    conn = d.get("connection") or {}
    sec = d.get("security") or {}
    tz = d.get("timezone") or {}
    asn = conn.get("asn")
    as_text = f"AS{asn} {conn.get('org') or ''}".strip() if asn else (conn.get("isp") or None)
    result = {
        "ip": d.get("ip"),
        "reverse_dns": d.get("reverse") if isinstance(d.get("reverse"), str) else None,
        "country": f"{d.get('country')} ({d.get('country_code')})",
        "region": d.get("region"),
        "city": d.get("city"),
        "zip": d.get("postal"),
        "lat": d.get("latitude"),
        "lon": d.get("longitude"),
        "maps_url": f"https://www.google.com/maps?q={d.get('latitude')},{d.get('longitude')}",
        "timezone": tz.get("id") if isinstance(tz, dict) else tz,
        "isp": conn.get("isp"),
        "org": conn.get("org"),
        "as": as_text,
        "asname": conn.get("domain"),
        "proxy_vpn": bool(sec.get("proxy") or sec.get("vpn") or sec.get("tor")),
        "hosting": bool(sec.get("hosting")),
        "mobile": bool(conn.get("mobile") or ((d.get("security") or {}).get("mobile"))),
    }

    kv("IP Address", result["ip"], MAGENTA)
    kv("Reverse DNS", result["reverse_dns"])
    kv("Location", f"{result['city']}, {result['region']}, {result['country']} ({result['zip']})", GREEN)
    kv("Coordinates", f"{result['lat']}, {result['lon']}")
    kv("Maps Link", result["maps_url"], CYAN)
    kv("Timezone", result["timezone"])
    kv("ISP", result["isp"])
    kv("Organization", result["org"])
    kv("ASN", result["as"] + (f" ({result['asname']})" if result["asname"] else ""))
    flags = []
    if result["proxy_vpn"]:
        flags.append(f"{YELLOW}Proxy/VPN{RESET}")
    if result["hosting"]:
        flags.append(f"{CYAN}Datacenter/Hosting{RESET}")
    if result["mobile"]:
        flags.append(f"{GREEN}Mobile Network{RESET}")
    if not flags:
        flags.append(f"{WHITE}Residential / Standard{RESET}")
    print(f"  {GREY}│{RESET} {CYAN}{'Network Flags':<18}{RESET}: {', '.join(flags)}{RESET}")

    ok("Done")
    return result


def dns_lookup(raw_domain):
    domain = extract_domain(raw_domain)
    section(f"DNS Records Lookup (DoH): {domain}")
    if not domain or "." not in domain:
        fail("Invalid domain name")
        return None

    result = {"domain": domain, "records": {}, "dmarc": []}
    found_any = False

    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"):
        vals = doh_query(domain, rtype)
        if vals:
            found_any = True
            result["records"][rtype] = vals
            joined = vals[0] if len(vals) == 1 else f"{vals[0]}  (+{len(vals) - 1} more)"
            kv(rtype, joined, MAGENTA if rtype in ("A", "MX") else CYAN)
            if len(vals) > 1:
                for extra in vals[1:8]:
                    print(f"  {GREY}│   {'':<16}  {WHITE}{clean_text(extra)}{RESET}")
                if len(vals) > 8:
                    print(f"  {GREY}│   {'':<16}  ... and {len(vals) - 8} more{RESET}")

    dmarc = doh_query(f"_dmarc.{domain}", "TXT")
    if dmarc:
        result["dmarc"] = dmarc
        kv("DMARC", dmarc[0], GREEN)

    if not found_any:
        warn("No public DNS records returned")
    else:
        ok("Done")
    return result


def whois_lookup(raw_domain):
    domain = extract_domain(raw_domain)
    section(f"RDAP / WHOIS Lookup: {domain}")
    if not domain or "." not in domain:
        fail("Invalid domain name")
        return None

    try:
        r = http_get(f"https://rdap.org/domain/{domain}", timeout=15)
        if r.status_code == 200 and "application" in (r.headers.get("Content-Type") or ""):
            d = r.json()
            registrar = None
            for ent in d.get("entities") or []:
                if "registrar" in (ent.get("roles") or []):
                    vcard = ent.get("vcardArray") or []
                    if len(vcard) == 2:
                        for item in vcard[1]:
                            if item and item[0] == "fn":
                                registrar = item[3]
                                break
                    if not registrar:
                        registrar = ent.get("handle")
                    if registrar:
                        break

            events = {ev.get("eventAction"): ev.get("eventDate") for ev in (d.get("events") or [])}
            nameservers = [ns.get("ldhName") for ns in (d.get("nameservers") or []) if ns.get("ldhName")]
            statuses = d.get("status") or []

            result = {
                "source": "RDAP",
                "domain": d.get("ldhName", domain),
                "handle": d.get("handle"),
                "registrar": registrar,
                "statuses": statuses,
                "nameservers": nameservers,
                "events": events,
                "dnssec": bool((d.get("secureDNS") or {}).get("delegationSigned")),
            }

            kv("Domain", result["domain"], MAGENTA)
            kv("Source", "RDAP (official)", CYAN)
            kv("Registrar", registrar)
            kv("Registry ID", result["handle"])
            kv("Registered", events.get("registration"), GREEN)
            kv("Expires", events.get("expiration"), YELLOW)
            kv("Last Changed", events.get("last changed"))
            kv("DNSSEC", "Signed" if result["dnssec"] else "Unsigned")
            if statuses:
                kv("Statuses", ", ".join(statuses[:5]))
            if nameservers:
                kv("Nameservers", nameservers[0])
                for ns in nameservers[1:6]:
                    print(f"  {GREY}│   {'':<16}  {WHITE}{clean_text(ns)}{RESET}")

            ok("Done")
            return result
    except Exception:
        pass

    info("RDAP unavailable for this TLD — falling back to public WHOIS API...")
    try:
        r = http_get(f"https://api.hackertarget.com/whois/?q={domain}", timeout=15)
        if r.status_code == 200 and r.text and "error" not in r.text.lower()[:40]:
            lines = [ln for ln in r.text.splitlines() if ln.strip()][:40]
            print()
            for ln in lines:
                print(f"  {GREY}│{RESET} {WHITE}{clean_text(ln[:200])}{RESET}")
            ok("Done")
            return {"source": "hackertarget", "domain": domain, "raw": safe_text(r.text, 4000)}
    except Exception as e:
        fail(f"WHOIS fallback failed: {describe_error(e)}")
        return None

    fail("Could not retrieve WHOIS/RDAP record for this domain")
    return None


def subdomain_finder(raw_domain):
    domain = extract_domain(raw_domain)
    section(f"Passive Subdomain Finder (CT Logs): {domain}")
    if not domain or "." not in domain:
        fail("Invalid domain name")
        return None

    info(f"Querying Certificate Transparency logs (crt.sh) for *.{domain}...")
    subs = set()
    source = "crt.sh"

    try:
        r = http_get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=25)
        if r.status_code == 200 and r.text.strip().startswith("["):
            for row in r.json():
                nv = row.get("name_value") or ""
                for line in nv.splitlines():
                    host = line.strip().lower().lstrip("*.")
                    if host.endswith(domain) and "@" not in host and " " not in host:
                        subs.add(host)
    except Exception:
        pass

    if not subs:
        info("crt.sh returned no results or timed out — trying passive fallback (HackerTarget)...")
        source = "hackertarget"
        try:
            r = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
            if r.status_code == 200 and "error" not in r.text.lower()[:30]:
                for line in r.text.splitlines():
                    parts = line.split(",")
                    if parts and parts[0].strip().endswith(domain):
                        subs.add(parts[0].strip().lower())
        except Exception as e:
            fail(f"Subdomain lookup failed: {e}")
            return None

    sorted_subs = sorted(subs)
    if not sorted_subs:
        warn("No subdomains discovered")
        return {"domain": domain, "source": source, "count": 0, "subdomains": []}

    ok(f"Discovered {len(sorted_subs)} unique subdomain(s) via {source}:")
    for s in sorted_subs[:40]:
        print(f"  {GREEN}[+]{RESET} {WHITE}{clean_text(s)}{RESET}")
    if len(sorted_subs) > 40:
        info(f"... and {len(sorted_subs) - 40} more (use report export to save the full list)")

    ok("Done")
    return {"domain": domain, "source": source, "count": len(sorted_subs), "subdomains": sorted_subs}


def _inspect_ssl(hostname, port=443):
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            return {
                "common_name": subject.get("commonName"),
                "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "sans_count": len(sans),
                "sans_sample": sans[:8],
                "protocol": ssock.version(),
            }


def http_headers(target):
    raw = target.strip()
    url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
    hostname = extract_domain(url)
    section(f"HTTP Headers & SSL Inspector: {hostname}")

    result = {"url": url, "hostname": hostname, "redirects": [], "security_headers": {}, "ssl": None}

    try:
        r = http_get(
            url,
            timeout=15,
            allow_redirects=True,
            headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        )
    except Exception as e:
        fail(f"HTTP request failed: {describe_error(e)}")
        return None

    if r.history:
        result["redirects"] = [{"status": h.status_code, "url": safe_text(h.url)} for h in r.history]
        ok("Redirect Chain:")
        for h in r.history:
            print(f"  {YELLOW}[→]{RESET} {h.status_code} {clean_text(h.url)}")
        print(f"  {GREEN}[✓]{RESET} {r.status_code} {clean_text(r.url)}")

    sec = r.elapsed.total_seconds() if r.elapsed else 0.0
    result["final_url"] = r.url
    result["status_code"] = r.status_code
    result["response_time_ms"] = round(sec * 1000)

    kv("Final URL", r.url, MAGENTA)
    kv("Status Code", r.status_code, GREEN if r.status_code < 400 else RED)
    kv("Response Time", f"{result['response_time_ms']} ms")

    interesting = [
        "Server", "X-Powered-By", "Via", "CF-Ray", "X-Vercel-Id",
        "X-Amz-Cf-Id", "X-Generator", "X-AspNet-Version", "Set-Cookie",
    ]
    headers_found = {}
    for h in interesting:
        val = r.headers.get(h)
        if val:
            shown = val[:120] + "..." if len(val) > 120 else val
            headers_found[h] = shown
            kv(h, shown)
    result["tech_headers"] = headers_found

    sec_checks = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    print()
    ok("Security Headers Audit:")
    for sh in sec_checks:
        val = r.headers.get(sh)
        result["security_headers"][sh] = bool(val)
        if val:
            print(f"  {GREEN}[+]{RESET} {sh:<30} {GREY}present{RESET}")
        else:
            print(f"  {YELLOW}[~]{RESET} {sh:<30} {GREY}missing{RESET}")

    try:
        ssl_info = _inspect_ssl(hostname)
        result["ssl"] = ssl_info
        print()
        ok("SSL / TLS Certificate:")
        kv("Common Name", ssl_info["common_name"], CYAN)
        kv("Issuer", ssl_info["issuer"])
        kv("Protocol", ssl_info["protocol"])
        kv("Valid Until", ssl_info["not_after"], GREEN)
        kv("SAN Domains", f"{ssl_info['sans_count']} total (e.g. {', '.join(ssl_info['sans_sample'][:4])})")
    except Exception as e:
        warn(f"SSL certificate inspection skipped: {e}")

    ok("Done")
    return result
