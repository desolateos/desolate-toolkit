import re
from collections import Counter

from .ui import (
    BOLD,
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
from .utils import GITHUB_API, github_headers, http_get, pretty_date, safe_text


def _rate_limit_hint(resp):
    reset = resp.headers.get("X-RateLimit-Reset")
    if reset and str(reset).isdigit():
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(int(reset), tz=timezone.utc).strftime("%H:%M:%S UTC")
        return f"GitHub API rate limit reached (resets at {dt}; set GITHUB_TOKEN for 5000 req/hr)"
    return "GitHub API rate limit reached (set GITHUB_TOKEN env var for 5000 req/hr)"


def _parse_repo_slug(raw):
    cleaned = raw.strip().rstrip("/")
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?$", cleaned, re.I)
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    if re.match(r"^[\w.-]+/[\w.-]+$", cleaned):
        return cleaned[:-4] if cleaned.endswith(".git") else cleaned
    return None


def _parse_username(raw):
    cleaned = raw.strip().strip("/")
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+?)(?:/.*)?$", cleaned, re.I)
    candidate = m.group(1) if m else cleaned.lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", candidate):
        return ""
    return candidate


def _is_noreply(email):
    if not email:
        return True
    low = email.lower()
    return "users.noreply.github.com" in low or "noreply" in low


def github_user(username):
    user = _parse_username(username)
    section(f"GitHub Profile Recon: {safe_text(user or username, 60)}")
    if not user:
        fail("Invalid GitHub username")
        return None

    try:
        r = http_get(f"{GITHUB_API}/users/{user}", headers=github_headers())
    except Exception as e:
        fail(f"Request error: {type(e).__name__}")
        return None

    if r.status_code == 404:
        fail("GitHub user not found")
        return None
    if r.status_code == 403:
        fail(_rate_limit_hint(r))
        return None
    if r.status_code != 200:
        fail(f"GitHub API returned HTTP {r.status_code}")
        return None

    d = r.json()
    result = {
        "login": d.get("login"),
        "id": d.get("id"),
        "name": d.get("name"),
        "type": d.get("type"),
        "email": d.get("email"),
        "company": d.get("company"),
        "blog": d.get("blog"),
        "location": d.get("location"),
        "bio": d.get("bio"),
        "twitter": d.get("twitter_username"),
        "hireable": d.get("hireable"),
        "public_repos": d.get("public_repos"),
        "public_gists": d.get("public_gists"),
        "followers": d.get("followers"),
        "following": d.get("following"),
        "created_at": pretty_date(d.get("created_at")),
        "updated_at": pretty_date(d.get("updated_at")),
        "avatar_url": d.get("avatar_url"),
        "profile_url": d.get("html_url"),
        "social_accounts": [],
    }

    kv("Login", result["login"], MAGENTA)
    kv("User ID", result["id"])
    kv("Name", result["name"])
    kv("Account Type", result["type"])
    if result["email"]:
        kv("Public Email", result["email"], GREEN)
    kv("Company", result["company"])
    kv("Location", result["location"])
    kv("Website / Blog", result["blog"])
    kv("Twitter / X", result["twitter"])
    kv("Bio", result["bio"])
    kv("Created", result["created_at"])
    kv("Last Updated", result["updated_at"])
    kv("Public Repos", result["public_repos"])
    kv("Public Gists", result["public_gists"])
    kv("Followers / Following", f"{result['followers']} / {result['following']}")
    kv("Profile URL", result["profile_url"])
    kv("Avatar", result["avatar_url"])

    try:
        sr = http_get(f"{GITHUB_API}/users/{user}/social_accounts", headers=github_headers(), timeout=10)
        if sr.status_code == 200:
            socials = sr.json()
            if socials:
                ok("Linked Social Accounts:")
                for acc in socials:
                    result["social_accounts"].append({"provider": acc.get("provider"), "url": acc.get("url")})
                    print(f"  {CYAN}[*]{RESET} {clean_text(acc.get('provider', 'link')):<12}: {WHITE}{clean_text(acc.get('url'))}{RESET}")
    except Exception:
        pass

    ok("Done")
    return result


def github_repo(raw_target):
    slug = _parse_repo_slug(raw_target)
    section(f"GitHub Repo Analyzer: {slug or raw_target}")
    if not slug:
        fail("Expected https://github.com/owner/repo or owner/repo")
        return None

    try:
        r = http_get(f"{GITHUB_API}/repos/{slug}", headers=github_headers())
    except Exception as e:
        fail(f"Request error: {type(e).__name__}")
        return None

    if r.status_code == 404:
        fail("Repository not found (or private)")
        return None
    if r.status_code == 403:
        fail("GitHub API rate limit reached (set GITHUB_TOKEN env var)")
        return None
    if r.status_code != 200:
        fail(f"GitHub API returned HTTP {r.status_code}")
        return None

    d = r.json()
    result = {
        "full_name": d.get("full_name"),
        "description": d.get("description"),
        "owner": (d.get("owner") or {}).get("login"),
        "homepage": d.get("homepage"),
        "language": d.get("language"),
        "stars": d.get("stargazers_count"),
        "forks": d.get("forks_count"),
        "watchers": d.get("subscribers_count"),
        "open_issues": d.get("open_issues_count"),
        "license": (d.get("license") or {}).get("spdx_id"),
        "topics": d.get("topics") or [],
        "is_fork": d.get("fork"),
        "default_branch": d.get("default_branch"),
        "created_at": pretty_date(d.get("created_at")),
        "pushed_at": pretty_date(d.get("pushed_at")),
        "html_url": d.get("html_url"),
        "languages": {},
        "top_contributors": [],
        "latest_release": None,
    }

    kv("Repository", result["full_name"], MAGENTA)
    kv("Owner", result["owner"])
    kv("Description", result["description"])
    kv("Homepage", result["homepage"])
    kv("Primary Language", result["language"], CYAN)
    kv("Stars / Forks", f"{result['stars']:,} ★  /  {result['forks']:,} forks", GREEN)
    kv("Open Issues", result["open_issues"])
    kv("License", result["license"])
    kv("Default Branch", result["default_branch"])
    kv("Is Fork", "Yes" if result["is_fork"] else "No")
    kv("Created", result["created_at"])
    kv("Last Push", result["pushed_at"])
    if result["topics"]:
        kv("Topics", ", ".join(result["topics"][:10]))

    try:
        lr = http_get(f"{GITHUB_API}/repos/{slug}/languages", headers=github_headers(), timeout=10)
        if lr.status_code == 200:
            langs = lr.json()
            total = sum(langs.values()) or 1
            result["languages"] = {k: round(v * 100 / total, 1) for k, v in langs.items()}
            if result["languages"]:
                lang_str = ", ".join(f"{k} ({v}%)" for k, v in list(result["languages"].items())[:6])
                kv("Languages", lang_str)
    except Exception:
        pass

    try:
        cr = http_get(f"{GITHUB_API}/repos/{slug}/contributors?per_page=8", headers=github_headers(), timeout=10)
        if cr.status_code == 200 and isinstance(cr.json(), list):
            result["top_contributors"] = [
                {"login": c.get("login"), "contributions": c.get("contributions")}
                for c in cr.json()[:8]
            ]
            if result["top_contributors"]:
                ok("Top Contributors:")
                for c in result["top_contributors"]:
                    print(f"  {CYAN}[*]{RESET} {WHITE}{clean_text(c['login']):<22}{RESET} {GREY}({c['contributions']} contributions){RESET}")
    except Exception:
        pass

    try:
        rr = http_get(f"{GITHUB_API}/repos/{slug}/releases/latest", headers=github_headers(), timeout=10)
        if rr.status_code == 200:
            rel = rr.json()
            result["latest_release"] = {
                "tag": rel.get("tag_name"),
                "name": rel.get("name"),
                "published_at": pretty_date(rel.get("published_at")),
            }
            kv("Latest Release", f"{result['latest_release']['tag']} ({result['latest_release']['published_at']})", YELLOW)
    except Exception:
        pass

    ok("Done")
    return result


def github_repo_emails(raw_target, pages=3):
    slug = _parse_repo_slug(raw_target)
    section(f"GitHub Commit Emails: {slug or raw_target}")
    if not slug:
        fail("Expected https://github.com/owner/repo or owner/repo")
        return None

    info(f"Scanning up to {pages * 100} recent commits of {slug}...")
    emails = Counter()
    names = {}
    logins = {}
    noreply_seen = set()

    for page in range(1, pages + 1):
        try:
            r = http_get(
                f"{GITHUB_API}/repos/{slug}/commits?per_page=100&page={page}",
                headers=github_headers(),
                timeout=15,
            )
        except Exception as e:
            fail(f"Request error: {type(e).__name__}")
            break
        if r.status_code == 409:
            warn("Repository appears to be empty (no commits)")
            break
        if r.status_code != 200:
            break
        batch = r.json()
        if not batch:
            break
        for c in batch:
            commit_obj = c.get("commit") or {}
            for role in ("author", "committer"):
                person = commit_obj.get(role) or {}
                e = (person.get("email") or "").strip().lower()
                n = person.get("name") or ""
                if not e:
                    continue
                if _is_noreply(e):
                    noreply_seen.add(e)
                    continue
                emails[e] += 1
                if n and e not in names:
                    names[e] = n
            gh_author = (c.get("author") or {}).get("login")
            author_email = ((commit_obj.get("author") or {}).get("email") or "").strip().lower()
            if gh_author and author_email and not _is_noreply(author_email):
                logins[author_email] = gh_author

    result = {
        "repo": slug,
        "emails": [],
        "noreply_addresses": sorted(noreply_seen),
    }

    if not emails:
        warn("No real emails found in scanned commits (all commits use GitHub noreply privacy addresses)")
        if noreply_seen:
            info(f"Found {len(noreply_seen)} noreply address(es): {', '.join(sorted(noreply_seen)[:5])}")
        return result

    ok(f"Found {len(emails)} unique real email(s):")
    for e, cnt in emails.most_common():
        entry = {"email": e, "count": cnt, "name": names.get(e), "github_login": logins.get(e)}
        result["emails"].append(entry)
        extra = []
        if entry["name"]:
            extra.append(f"name: {entry['name']}")
        if entry["github_login"]:
            extra.append(f"@{entry['github_login']}")
        suffix = f"  {GREY}({', '.join(extra)}){RESET}" if extra else ""
        print(f"  {GREEN}[+]{RESET} {WHITE}{clean_text(e):<38}{RESET} {CYAN}({cnt}x){RESET}{suffix}")

    ok("Done")
    return result


def github_email(target):
    raw = target.strip()
    repo_slug = _parse_repo_slug(raw)
    section_title = f"GitHub Real-Email Lookup: {repo_slug}" if repo_slug else f"GitHub Real-Email Lookup: {_parse_username(raw)}"
    section(section_title)

    profile = {}
    target_login = None
    emails = Counter()
    names = {}
    logins = {}
    sources = {}
    noreply_seen = set()
    noreply_counts = Counter()
    verified = set()
    latest_commit = None

    def _record_email(e, n, login, src_label, weight=1, is_target=False):
        if not e:
            return
        el = safe_text(e, 254).strip().lower()
        if not el or "@" not in el:
            return
        if _is_noreply(el):
            noreply_seen.add(el)
            noreply_counts[el] += 1
            return
        emails[el] += weight
        n = safe_text(n, 100) if n else ""
        login = safe_text(login, 60) if login else ""
        if n and el not in names:
            names[el] = n
        if login and el not in logins:
            logins[el] = login
        if is_target or (target_login and login and login.lower() == target_login):
            verified.add(el)
        sources.setdefault(el, set()).add(safe_text(src_label, 80))

    def _capture_latest(commit):
        nonlocal latest_commit
        if latest_commit is not None:
            return
        a = (commit.get("commit") or {}).get("author") or {}
        latest_commit = {
            "name": safe_text(a.get("name"), 100) or None,
            "email": safe_text(a.get("email"), 254).lower() or None,
            "login": safe_text((commit.get("author") or {}).get("login"), 60) or None,
            "date": pretty_date(a.get("date")),
        }

    if repo_slug:
        owner, _ = repo_slug.split("/", 1)
        target_login = owner.lower()
        try:
            pr = http_get(f"{GITHUB_API}/users/{owner}", headers=github_headers(), timeout=10)
            if pr.status_code == 200:
                profile = pr.json()
                if profile.get("email"):
                    _record_email(profile["email"], profile.get("name"), profile.get("login"), "public profile", weight=50)
        except Exception:
            pass

        info(f"Scanning commits in repository {repo_slug} (looking for @{owner}'s commits first)...")

        try:
            qr = http_get(f"{GITHUB_API}/repos/{repo_slug}/commits?per_page=1", headers=github_headers(), timeout=12)
            if qr.status_code == 200 and qr.json():
                _capture_latest(qr.json()[0])
        except Exception:
            pass

        for page in range(1, 6):
            try:
                r = http_get(
                    f"{GITHUB_API}/repos/{repo_slug}/commits?per_page=100&author={owner}&page={page}",
                    headers=github_headers(),
                    timeout=15,
                )
            except Exception as e:
                fail(f"Request error: {type(e).__name__}")
                break
            if r.status_code != 200:
                break
            batch = r.json()
            if not batch:
                break
            for c in batch:
                a = (c.get("commit") or {}).get("author") or {}
                cm = (c.get("commit") or {}).get("committer") or {}
                gh_login = (c.get("author") or {}).get("login")
                _record_email(a.get("email"), a.get("name"), gh_login, repo_slug, is_target=True)
                if cm.get("email") and cm.get("email") == a.get("email"):
                    pass
            if len(batch) < 100:
                break

        if not emails and profile.get("public_repos", 0) > 0:
            warn(f"No real email found in {repo_slug} for @{owner}; scanning @{owner}'s personal repos...")
            try:
                rr = http_get(f"{GITHUB_API}/users/{owner}/repos?per_page=20&sort=pushed", headers=github_headers(), timeout=15)
            except Exception:
                rr = None
            if rr is not None and rr.status_code == 200:
                for repo in rr.json():
                    if repo.get("fork"):
                        continue
                    full = repo.get("full_name")
                    if not full:
                        continue
                    try:
                        cr = http_get(f"{GITHUB_API}/repos/{full}/commits?per_page=100&author={owner}", headers=github_headers(), timeout=12)
                    except Exception:
                        continue
                    if cr.status_code == 200:
                        for c in cr.json():
                            a = (c.get("commit") or {}).get("author") or {}
                            gh_login = (c.get("author") or {}).get("login")
                            _record_email(a.get("email"), a.get("name"), gh_login, full, is_target=True)
                    if emails:
                        break
    else:
        username = _parse_username(raw)
        if not username:
            fail("Invalid GitHub username or repository")
            return None
        target_login = username.lower()
        try:
            r = http_get(f"{GITHUB_API}/users/{username}", headers=github_headers(), timeout=12)
        except Exception as e:
            fail(f"Request error: {type(e).__name__}")
            return None
        if r.status_code == 404:
            fail("GitHub user not found")
            return None
        if r.status_code == 403:
            fail("GitHub API rate limit reached (set GITHUB_TOKEN env var)")
            return None
        if r.status_code != 200:
            fail(f"GitHub API returned HTTP {r.status_code}")
            return None

        profile = r.json()
        kv("Profile", f"{profile.get('login')} ({profile.get('name') or 'no name'})", MAGENTA)
        if profile.get("email"):
            ok(f"Public profile email: {GREEN}{profile['email']}{RESET}")
            _record_email(profile["email"], profile.get("name"), profile.get("login"), "public profile", weight=50)

        info(f"Checking public push events and recent repositories of @{username}...")
        try:
            er = http_get(f"{GITHUB_API}/users/{username}/events/public?per_page=100", headers=github_headers(), timeout=12)
            if er.status_code == 200:
                for ev in er.json():
                    if ev.get("type") == "PushEvent":
                        repo_name = (ev.get("repo") or {}).get("name", "event")
                        for c in (ev.get("payload") or {}).get("commits") or []:
                            a = c.get("author") or {}
                            _record_email(a.get("email"), a.get("name"), username, f"push:{repo_name}", is_target=True)
        except Exception:
            pass

        try:
            rr = http_get(f"{GITHUB_API}/users/{username}/repos?per_page=30&sort=pushed", headers=github_headers(), timeout=15)
        except Exception:
            rr = None

        if rr and rr.status_code == 200:
            repos = sorted(rr.json(), key=lambda x: (x.get("fork", False), x.get("name", "")))
            scanned = 0
            for repo in repos:
                if scanned >= 15:
                    break
                full = repo.get("full_name")
                if not full:
                    continue
                scanned += 1
                try:
                    cr = http_get(
                        f"{GITHUB_API}/repos/{full}/commits?per_page=100&author={username}",
                        headers=github_headers(),
                        timeout=12,
                    )
                except Exception:
                    continue
                if cr.status_code != 200:
                    continue
                batch = cr.json()
                if batch:
                    _capture_latest(batch[0])
                for c in batch:
                    a = (c.get("commit") or {}).get("author") or {}
                    gh_login = (c.get("author") or {}).get("login")
                    _record_email(a.get("email"), a.get("name"), gh_login, full, is_target=True)
                if emails and max(emails.values()) >= 20 and len(sources.get(emails.most_common(1)[0][0], set())) >= 2:
                    break

    if latest_commit and latest_commit.get("email"):
        print()
        ok("Latest commit email (Butcher-Tools style):")
        print(
            f"  {GREEN}[+]{RESET} {WHITE}{latest_commit['email']}{RESET}"
            f" {CYAN}({latest_commit.get('name') or 'unknown'}, {latest_commit.get('date') or 'n/a'}){RESET}"
        )
        if _is_noreply(latest_commit["email"]):
            info("That is a GitHub privacy (noreply) address — it embeds the account ID, not a mailbox.")

    if not emails:
        if noreply_counts:
            best_nr = noreply_counts.most_common(1)[0][0]
            warn("No real mailbox exposed — the account commits using GitHub noreply privacy addresses.")
            ok("Noreply address(es) observed:")
            for e, cnt in noreply_counts.most_common():
                print(f"  {GREEN}[+]{RESET} {WHITE}{e}{RESET} {CYAN}({cnt} hits){RESET}")
            m = re.search(r"^(?:(\d+)\+)?([\w.-]+)@users\.noreply\.github\.com$", best_nr)
            if m:
                info(f"Account ID embedded: {m.group(1) or 'n/a'} · username: {m.group(2)}")
            ok("Done")
            return {
                "target": raw,
                "most_likely": best_nr,
                "noreply_only": True,
                "candidates": [],
                "noreply": sorted(noreply_seen),
                "latest_commit": latest_commit,
            }
        warn("No real email exposed — this user commits using GitHub noreply privacy protection.")
        if noreply_seen:
            info(f"Observed noreply address(es): {', '.join(sorted(noreply_seen))}")
        return {"target": raw, "most_likely": None, "candidates": [], "noreply": sorted(noreply_seen)}

    def _rank(item):
        e, cnt = item
        src = sources.get(e, set())
        return (
            0 if "public profile" in src else 1,
            0 if e in verified else 1,
            -cnt,
        )

    candidates = []
    print()
    ok("Candidate real emails (ranked by evidence):")
    for e, cnt in sorted(emails.items(), key=_rank):
        src_list = sorted(sources.get(e, set()))
        entry = {
            "email": e,
            "score": cnt,
            "name_in_commits": names.get(e),
            "commit_login": logins.get(e),
            "sources": src_list,
            "is_public_profile": "public profile" in src_list,
            "is_linked_account": e in verified,
        }
        candidates.append(entry)

        tags = ""
        if entry["is_public_profile"]:
            tags += f" {GREEN}★ PUBLIC PROFILE{RESET}"
        if entry["is_linked_account"]:
            tags += f" {MAGENTA}★ LINKED TO @{target_login or profile.get('login')}{RESET}"
        print(f"  {GREEN}[+]{RESET} {WHITE}{e}{RESET} {CYAN}({cnt} hits){RESET}{tags}")
        if entry["name_in_commits"]:
            match_note = ""
            if profile.get("name") and entry["name_in_commits"].strip().lower() == profile["name"].strip().lower():
                match_note = f" {MAGENTA}(matches profile name){RESET}"
            print(f"      {GREY}↳ commit name : {entry['name_in_commits']}{RESET}{match_note}")
        if entry["commit_login"]:
            print(f"      {GREY}↳ github login: @{entry['commit_login']}{RESET}")
        shown_src = ", ".join(src_list[:4]) + (f" (+{len(src_list) - 4})" if len(src_list) > 4 else "")
        print(f"      {GREY}↳ seen in     : {shown_src}{RESET}")

    if noreply_counts:
        print()
        info(f"Also observed {len(noreply_counts)} noreply address(es): {', '.join(noreply_counts)}")

    best = candidates[0]["email"]
    print(f"\n  {BOLD}{MAGENTA}★ MOST LIKELY REAL EMAIL: {best}{RESET}")
    if best not in verified and "public profile" not in sources.get(best, set()):
        warn("Commit author emails can be set to anything — treat this as a lead, not proof.")

    ok("Done")
    return {
        "target": raw,
        "most_likely": best,
        "noreply_only": False,
        "candidates": candidates,
        "noreply": sorted(noreply_seen),
        "latest_commit": latest_commit,
    }
