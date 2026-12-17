import re
from urllib.parse import urlparse

from .ui import (
    CYAN,
    GREEN,
    GREY,
    MAGENTA,
    RESET,
    WHITE,
    YELLOW,
    fail,
    info,
    kv,
    ok,
    section,
    warn,
)
from .utils import http_get, snowflake_to_date, snowflake_to_dt

USER_FLAGS = {
    1 << 0: "Discord Employee",
    1 << 1: "Partnered Server Owner",
    1 << 2: "HypeSquad Events",
    1 << 3: "Bug Hunter Level 1",
    1 << 6: "House Bravery",
    1 << 7: "House Brilliance",
    1 << 8: "House Balance",
    1 << 9: "Early Supporter",
    1 << 10: "Team User",
    1 << 14: "Bug Hunter Level 2",
    1 << 16: "Verified Bot",
    1 << 17: "Early Verified Bot Developer",
    1 << 18: "Moderator Programs Alumni",
    1 << 22: "Active Developer",
}

VERIFICATION_LEVELS = {
    0: "None",
    1: "Low (Verified Email)",
    2: "Medium (Registered >5 min)",
    3: "High (Member >10 min)",
    4: "Very High (Verified Phone)",
}


def decode_flags(flags):
    if not flags:
        return []
    return [name for bit, name in USER_FLAGS.items() if flags & bit]


def extract_invite_code(raw):
    raw = raw.strip()
    m = re.search(r"(?:discord\.gg/|discord(?:app)?\.com/invite/)([A-Za-z0-9-]+)", raw, re.I)
    if m:
        return m.group(1)
    return raw.rstrip("/").split("/")[-1]


def discord_invite(raw_code):
    code = extract_invite_code(raw_code)
    section(f"Discord Invite Inspector: {code}")
    if not re.fullmatch(r"[A-Za-z0-9-]{2,64}", code):
        fail("Invalid invite code (letters, digits and hyphens only)")
        return None

    try:
        r = http_get(
            f"https://discord.com/api/v9/invites/{code}?with_counts=true&with_expiration=true",
            headers={"Accept": "application/json"},
        )
    except Exception as e:
        fail(f"Request error: {type(e).__name__}")
        return None

    if r.status_code == 404:
        fail("Invite not found or expired")
        return None
    if r.status_code == 429:
        fail("Discord rate limit reached — try again in a minute")
        return None
    if r.status_code != 200:
        fail(f"Discord API returned HTTP {r.status_code}")
        return None

    d = r.json()
    guild = d.get("guild") or {}
    chan = d.get("channel") or {}
    inviter = d.get("inviter") or {}

    result = {
        "code": d.get("code", code),
        "guild": {},
        "channel": {},
        "inviter": {},
        "members": d.get("approximate_member_count"),
        "online": d.get("approximate_presence_count"),
        "expires_at": d.get("expires_at"),
    }

    gid = guild.get("id")
    g_info = {
        "name": guild.get("name"),
        "id": gid,
        "created_at": snowflake_to_date(gid) if gid else None,
        "description": guild.get("description"),
        "verification_level": VERIFICATION_LEVELS.get(guild.get("verification_level"), "Unknown"),
        "boost_tier": guild.get("premium_tier"),
        "vanity_url": f"https://discord.gg/{guild['vanity_url_code']}" if guild.get("vanity_url_code") else None,
        "features": guild.get("features") or [],
    }
    if gid and guild.get("icon"):
        ext = "gif" if guild["icon"].startswith("a_") else "png"
        g_info["icon_url"] = f"https://cdn.discordapp.com/icons/{gid}/{guild['icon']}.{ext}?size=512"
    if gid and guild.get("banner"):
        g_info["banner_url"] = f"https://cdn.discordapp.com/banners/{gid}/{guild['banner']}.png?size=1024"
    result["guild"] = g_info

    kv("Guild Name", g_info["name"], MAGENTA)
    kv("Guild ID", g_info["id"])
    kv("Guild Created", g_info["created_at"])
    kv("Verification", g_info["verification_level"])
    if g_info.get("boost_tier"):
        kv("Boost Level", f"Tier {g_info['boost_tier']}", GREEN)
    if g_info.get("vanity_url"):
        kv("Vanity Invite", g_info["vanity_url"], GREEN)
    if g_info.get("description"):
        kv("Description", g_info["description"])
    if g_info.get("icon_url"):
        kv("Guild Icon", g_info["icon_url"])
    if g_info.get("banner_url"):
        kv("Guild Banner", g_info["banner_url"])
    if g_info["features"]:
        highlights = [f for f in g_info["features"] if f in (
            "VERIFIED", "PARTNERED", "COMMUNITY", "DISCOVERABLE", "MONETIZED",
            "VANITY_URL", "ANIMATED_BANNER", "BANNER", "WELCOME_SCREEN_ENABLED"
        )]
        shown = highlights if highlights else g_info["features"][:8]
        kv("Key Features", ", ".join(shown) + (f" (+{len(g_info['features']) - len(shown)} more)" if len(g_info["features"]) > len(shown) else ""))

    if chan:
        c_info = {"id": chan.get("id"), "name": chan.get("name"), "type": chan.get("type")}
        result["channel"] = c_info
        kv("Target Channel", f"#{c_info.get('name')} (id: {c_info.get('id')}, type: {c_info.get('type')})", CYAN)

    if inviter and inviter.get("id"):
        i_info = {
            "id": inviter["id"],
            "username": inviter.get("username"),
            "global_name": inviter.get("global_name"),
            "created_at": snowflake_to_date(inviter["id"]),
        }
        if inviter.get("avatar"):
            ext = "gif" if inviter["avatar"].startswith("a_") else "png"
            i_info["avatar_url"] = f"https://cdn.discordapp.com/avatars/{inviter['id']}/{inviter['avatar']}.{ext}?size=512"
        result["inviter"] = i_info
        print()
        ok("Invite Creator Found:")
        kv("Inviter", f"{i_info.get('username')}" + (f" ({i_info['global_name']})" if i_info.get("global_name") else ""), MAGENTA)
        kv("Inviter ID", i_info["id"])
        kv("Inviter Created", i_info["created_at"])
        if i_info.get("avatar_url"):
            kv("Inviter Avatar", i_info["avatar_url"])

    if result["members"] is not None:
        kv("Members", f"{result['members']:,} total / {result['online']:,} online", GREEN)
    if result["expires_at"]:
        kv("Expires At", result["expires_at"], YELLOW)

    ok("Done")
    return result


def _lookup_discord_user_api(user_id):
    try:
        r = http_get(f"https://japi.rest/discord/v1/user/{user_id}", timeout=12)
        if r.status_code == 200:
            payload = r.json().get("data")
            if payload and payload.get("id"):
                return "japi.rest", payload
    except Exception:
        pass

    try:
        r = http_get(f"https://discordlookup.mesalytic.moe/v1/user/{user_id}", timeout=12)
        if r.status_code == 200:
            payload = r.json()
            if payload and payload.get("id"):
                return "discordlookup.mesalytic.moe", payload
    except Exception:
        pass

    return None, None


def discord_user(user_id):
    uid = str(user_id).strip()
    section(f"Discord User Lookup: {uid}")

    if not uid.isdigit() or len(uid) < 17 or len(uid) > 20:
        fail("Invalid Discord User ID (expected 17-20 digit snowflake)")
        return None

    try:
        created = snowflake_to_date(uid)
    except ValueError as e:
        fail(f"Invalid snowflake: {e}")
        return None

    result = {"id": uid, "created_at": created, "source": None}

    kv("User ID", uid, CYAN)
    kv("Account Created", created, GREEN)
    info("Querying public lookup services...")

    source, d = _lookup_discord_user_api(uid)
    if not d:
        warn("Public lookup services returned no data (user not cached or API busy).")
        warn("Snowflake creation timestamp above is mathematically exact.")
        return result

    result["source"] = source
    username = d.get("username")
    global_name = d.get("global_name")
    discrim = str(d.get("discriminator") or "0")
    flags = d.get("public_flags") or 0
    badges = decode_flags(flags)
    if d.get("badges") and isinstance(d["badges"], list):
        badges = d["badges"]

    avatar_hash = None
    avatar_url = None
    banner_url = None
    banner_color = d.get("banner_color")

    if isinstance(d.get("avatar"), dict):
        avatar_hash = d["avatar"].get("id")
        avatar_url = d["avatar"].get("link")
    else:
        avatar_hash = d.get("avatar")
        if avatar_hash:
            ext = "gif" if str(avatar_hash).startswith("a_") else "png"
            avatar_url = f"https://cdn.discordapp.com/avatars/{uid}/{avatar_hash}.{ext}?size=512"

    if isinstance(d.get("banner"), dict):
        banner_url = d["banner"].get("link")
        banner_color = banner_color or d["banner"].get("color")
    elif d.get("banner"):
        ext = "gif" if str(d["banner"]).startswith("a_") else "png"
        banner_url = f"https://cdn.discordapp.com/banners/{uid}/{d['banner']}.{ext}?size=1024"

    result.update({
        "username": username,
        "global_name": global_name,
        "discriminator": discrim,
        "bot": d.get("bot", False),
        "badges": badges,
        "banner_color": banner_color,
        "avatar_url": avatar_url,
        "banner_url": banner_url,
    })

    kv("Username", username, MAGENTA)
    if global_name:
        kv("Display Name", global_name, WHITE)
    if discrim and discrim != "0":
        kv("Legacy Tag", f"{username}#{discrim}")
    if d.get("bot"):
        kv("Account Type", "BOT", YELLOW)
    if badges:
        kv("Public Badges", ", ".join(badges), CYAN)
    if banner_color:
        kv("Banner Color", banner_color)
    if avatar_url:
        kv("Avatar URL", avatar_url)
    if banner_url:
        kv("Banner URL", banner_url)
    if d.get("clan") and isinstance(d["clan"], dict) and d["clan"].get("tag"):
        kv("Guild Tag", f"[{d['clan']['tag']}] {d['clan'].get('identity_guild_id', '')}")

    print(f"  {GREY}│ source: {source}{RESET}")
    ok("Done")
    return result


def discord_bot_invite(bot_id):
    bid = str(bot_id).strip()
    section(f"Discord Bot / Application Info: {bid}")

    if not bid.isdigit() or len(bid) < 17 or len(bid) > 20:
        fail("Invalid Bot/Application ID (expected 17-20 digit snowflake)")
        return None

    try:
        created = snowflake_to_date(bid)
    except ValueError as e:
        fail(f"Invalid snowflake: {e}")
        return None

    result = {
        "bot_id": bid,
        "created_at": created,
        "invite_urls": {
            "minimal": f"https://discord.com/oauth2/authorize?client_id={bid}&permissions=2048&scope=bot%20applications.commands",
            "moderator": f"https://discord.com/oauth2/authorize?client_id={bid}&permissions=268561494&scope=bot%20applications.commands",
            "admin": f"https://discord.com/oauth2/authorize?client_id={bid}&permissions=8&scope=bot%20applications.commands",
        },
    }

    kv("Bot / App ID", bid, CYAN)
    kv("Created At", created, GREEN)

    try:
        r = http_get(f"https://discord.com/api/v9/applications/{bid}/rpc", timeout=12)
        if r.status_code == 200:
            app = r.json()
            result["name"] = app.get("name")
            result["description"] = app.get("description")
            result["bot_public"] = app.get("bot_public")
            result["verified"] = app.get("is_verified")
            kv("App Name", result.get("name"), MAGENTA)
            kv("Description", result.get("description"))
            kv("Public Bot", result.get("bot_public"))
            kv("Verified", result.get("verified"))
            if app.get("icon"):
                result["icon_url"] = f"https://cdn.discordapp.com/app-icons/{bid}/{app['icon']}.png?size=512"
                kv("App Icon", result["icon_url"])
    except Exception:
        pass

    print()
    ok("OAuth2 Invite Links:")
    for preset, url in result["invite_urls"].items():
        print(f"  {CYAN}[*]{RESET} {WHITE}{preset:<10}{RESET}: {url}")

    ok("Done")
    return result


def discord_webhook_info(webhook_url):
    url = webhook_url.strip()
    section("Discord Webhook Info (Read-Only)")

    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.netloc not in ("discord.com", "discordapp.com") or "/api/webhooks/" not in parsed.path:
        fail("Expected https://discord.com/api/webhooks/<id>/<token>")
        return None

    try:
        r = http_get(url, timeout=12)
    except Exception as e:
        fail(f"Request error: {type(e).__name__} (webhook URL hidden)")
        return None

    if r.status_code == 404 or r.status_code == 401:
        fail("Webhook is invalid or no longer exists")
        return None
    if r.status_code != 200:
        fail(f"Discord returned HTTP {r.status_code}")
        return None

    d = r.json()
    wid = d.get("id")
    gid = d.get("guild_id")
    cid = d.get("channel_id")

    result = {
        "id": wid,
        "created_at": snowflake_to_date(wid) if wid else None,
        "name": d.get("name"),
        "guild_id": gid,
        "guild_created_at": snowflake_to_date(gid) if gid else None,
        "channel_id": cid,
        "channel_created_at": snowflake_to_date(cid) if cid else None,
        "application_id": d.get("application_id"),
        "avatar_url": f"https://cdn.discordapp.com/avatars/{wid}/{d['avatar']}.png" if wid and d.get("avatar") else None,
    }

    kv("Webhook Name", result["name"], MAGENTA)
    kv("Webhook ID", wid)
    kv("Webhook Created", result["created_at"], GREEN)
    kv("Guild ID", gid)
    kv("Guild Created", result["guild_created_at"])
    kv("Channel ID", cid)
    kv("Channel Created", result["channel_created_at"])
    if result["application_id"]:
        kv("Application ID", result["application_id"])
    if result["avatar_url"]:
        kv("Avatar URL", result["avatar_url"])

    ok("Done (read-only inspection, no messages sent)")
    return result
