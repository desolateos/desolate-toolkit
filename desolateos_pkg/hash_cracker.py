import gzip
import hashlib
import itertools
import math
import multiprocessing
import os
import string
import struct
import sys
import time
import zlib

from .ui import (
    CYAN,
    GREEN,
    MAGENTA,
    RED,
    RESET,
    WHITE,
    YELLOW,
    fail,
    info,
    kv,
    ok,
    prompt,
    section,
    warn,
)

HEX_ALGOS = {
    "md5": ("hashlib", "md5", "utf-8"),
    "sha1": ("hashlib", "sha1", "utf-8"),
    "sha224": ("hashlib", "sha224", "utf-8"),
    "sha256": ("hashlib", "sha256", "utf-8"),
    "sha384": ("hashlib", "sha384", "utf-8"),
    "sha512": ("hashlib", "sha512", "utf-8"),
    "sha3_256": ("hashlib", "sha3_256", "utf-8"),
    "sha3_512": ("hashlib", "sha3_512", "utf-8"),
    "blake2s": ("hashlib", "blake2s", "utf-8"),
    "blake2b": ("hashlib", "blake2b", "utf-8"),
    "crc32": ("crc32", None, "utf-8"),
    "ntlm": ("md4", None, "utf-16-le"),
}

HEX_LENGTH_MAP = {
    8: ["crc32"],
    32: ["md5", "ntlm"],
    40: ["sha1"],
    56: ["sha224"],
    64: ["sha256", "sha3_256", "blake2s"],
    96: ["sha384"],
    128: ["sha512", "sha3_512", "blake2b"],
}

CRYPT_ALGOS = {"md5crypt", "sha256crypt", "sha512crypt"}
CRYPT_PREFIX = {"1": "md5crypt", "5": "sha256crypt", "6": "sha512crypt"}
SLOW_ALGOS = CRYPT_ALGOS | {"bcrypt"}

CHARSET_PRESETS = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "?a": string.ascii_letters + string.digits,
    "?h": "0123456789abcdef",
    "?x": "0123456789abcdefABCDEF",
}

LEET = str.maketrans({
    "a": "4", "e": "3", "o": "0", "s": "5", "i": "1", "t": "7", "l": "1",
    "A": "4", "E": "3", "O": "0", "S": "5", "I": "1", "T": "7", "L": "1",
})

DICT_SUFFIXES = ("", "1", "12", "123", "1234", "!", "!!", "@", "#", "0", "01",
                 "007", "69", "88", "99", "2024", "2025", "2026", "123!", "1!")


def _rol32(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _md4(data):
    msg = bytearray(data)
    bitlen = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bitlen)

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    mask = 0xFFFFFFFF

    def f(x, y, z):
        return (x & y) | (~x & z)

    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def h(x, y, z):
        return x ^ y ^ z

    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        a, b, c, d = a0, b0, c0, d0

        for i in range(0, 16, 4):
            a = _rol32(a + f(b, c, d) + x[i], 3)
            d = _rol32(d + f(a, b, c) + x[i + 1], 7)
            c = _rol32(c + f(d, a, b) + x[i + 2], 11)
            b = _rol32(b + f(c, d, a) + x[i + 3], 19)

        for i in range(4):
            a = _rol32(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = _rol32(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = _rol32(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = _rol32(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)

        for i in (0, 2, 1, 3):
            a = _rol32(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = _rol32(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = _rol32(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = _rol32(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)

        a0 = (a0 + a) & mask
        b0 = (b0 + b) & mask
        c0 = (c0 + c) & mask
        d0 = (d0 + d) & mask

    return struct.pack("<4I", a0, b0, c0, d0)


def _digest_bytes(algo, data):
    kind, name, _ = HEX_ALGOS[algo]
    if kind == "md4":
        return _md4(data)
    if kind == "crc32":
        return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")
    return getattr(hashlib, name)(data).digest()


def _hex_digest(algo, cand):
    _, _, enc = HEX_ALGOS[algo]
    return _digest_bytes(algo, cand.encode(enc, "ignore"))


def digest_size(algo):
    if algo in CRYPT_ALGOS or algo == "bcrypt":
        return None
    kind, name, _ = HEX_ALGOS[algo]
    if kind == "crc32":
        return 4
    if kind == "md4":
        return 16
    return hashlib.new(name).digest_size

B64_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

_MD5_TRIPLES = [
    (0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5),
]
_SHA256_TRIPLES = [
    (0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14),
    (15, 25, 5), (6, 16, 26), (27, 7, 17), (18, 28, 8), (9, 19, 29),
]
_SHA512_TRIPLES = [
    (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4),
    (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
    (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
    (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
    (62, 20, 41),
]
_CRYPT_TAIL = {
    "md5crypt": (None, None, 11, 2),
    "sha256crypt": (None, 31, 30, 3),
    "sha512crypt": (None, None, 63, 2),
}


def _b64_from_24bit(b2, b1, b0, n):
    w = ((b2 & 0xFF) << 16) | ((b1 & 0xFF) << 8) | (b0 & 0xFF)
    out = []
    for _ in range(n):
        out.append(B64_ALPHABET[w & 0x3F])
        w >>= 6
    return "".join(out)


def _crypt_encode(digest, algo):
    triples = {"md5crypt": _MD5_TRIPLES,
               "sha256crypt": _SHA256_TRIPLES,
               "sha512crypt": _SHA512_TRIPLES}[algo]
    parts = [_b64_from_24bit(digest[a], digest[b], digest[c], 4) for a, b, c in triples]
    tail = _CRYPT_TAIL[algo]
    parts.append(_b64_from_24bit(
        *(0 if x is None else digest[x] for x in tail[:3]), tail[3]
    ))
    return "".join(parts)


def _md5_crypt(password, salt):
    salt = salt[:8]
    magic = b"$1$"
    final = hashlib.md5(password + salt + password).digest()

    ctx = hashlib.md5(password + magic + salt)
    cnt = len(password)
    while cnt > 0:
        ctx.update(final[:min(cnt, 16)])
        cnt -= 16

    i = len(password)
    while i:
        ctx.update(b"\x00" if i & 1 else password[:1])
        i >>= 1
    final = ctx.digest()

    for r in range(1000):
        c = hashlib.md5()
        c.update(password if r & 1 else final)
        if r % 3:
            c.update(salt)
        if r % 7:
            c.update(password)
        c.update(final if r & 1 else password)
        final = c.digest()

    return _crypt_encode(final, "md5crypt")


def _sha_crypt(password, salt, rounds, algo):
    sha = hashlib.sha256 if algo == "sha256crypt" else hashlib.sha512
    dlen = sha().digest_size

    b_digest = sha(password + salt + password).digest()
    a_ctx = sha(password + salt)
    cnt = len(password)
    while cnt > dlen:
        a_ctx.update(b_digest)
        cnt -= dlen
    a_ctx.update(b_digest[:cnt])
    i = len(password)
    while i:
        a_ctx.update(b_digest if i & 1 else password)
        i >>= 1
    a_digest = a_ctx.digest()

    dp = sha()
    for _ in range(len(password)):
        dp.update(password)
    dp = dp.digest()
    p_seq = (dp * (len(password) // dlen + 1))[:len(password)]

    ds = sha()
    for _ in range(16 + a_digest[0]):
        ds.update(salt)
    ds = ds.digest()
    s_seq = (ds * (len(salt) // dlen + 1))[:len(salt)]

    c = a_digest
    for r in range(rounds):
        ctx = sha()
        ctx.update(p_seq if r & 1 else c)
        if r % 3:
            ctx.update(s_seq)
        if r % 7:
            ctx.update(p_seq)
        ctx.update(c if r & 1 else p_seq)
        c = ctx.digest()

    return _crypt_encode(c, algo)


def _crypt_digest(algo, cand, salt, rounds):
    pw = cand.encode("utf-8", "ignore")
    if algo == "md5crypt":
        return _md5_crypt(pw, salt)
    return _sha_crypt(pw, salt, rounds, algo)


def _parse_crypt(h):
    parts = h.split("$")
    if len(parts) < 4 or not parts[0] == "":
        return None
    algo = CRYPT_PREFIX.get(parts[1])
    if algo is None:
        return None
    idx = 2
    rounds = 1000 if algo == "md5crypt" else 5000
    if parts[2].startswith("rounds="):
        try:
            rounds = int(parts[2][7:])
        except ValueError:
            return None
        idx = 3
    if len(parts) < idx + 2 or not parts[idx]:
        return None
    salt = parts[idx][:16].encode("utf-8", "ignore")
    expected = parts[idx + 1]
    if algo != "md5crypt":
        rounds = max(1000, min(rounds, 999999999))
    return algo, salt, rounds, expected


def _is_hex(s):
    return len(s) > 0 and all(c in "0123456789abcdefABCDEF" for c in s)


def detect_algos(h):
    s = (h or "").strip()
    if not s:
        return [], "empty hash"
    if s.startswith("$2"):
        return ["bcrypt"], "bcrypt hash — dictionary attack only (slow by design)"
    if s.startswith("$argon2"):
        return [], "Argon2 is not supported (memory-hard by design)"
    if s.startswith("$y$"):
        return [], "yescrypt is not supported"
    if s.startswith("$"):
        parsed = _parse_crypt(s)
        if parsed:
            algo, _salt, rounds, _exp = parsed
            extra = f" ({rounds} rounds)" if algo != "md5crypt" else ""
            return [algo], f"Unix crypt hash -> {algo}{extra}"
        return [], "unknown/unsupported crypt format"
    if _is_hex(s):
        names = HEX_LENGTH_MAP.get(len(s))
        if names:
            if len(names) > 1:
                return list(names), f"ambiguous {len(s)}-hex — trying: {', '.join(names)}"
            return list(names), f"{len(s)}-hex -> {names[0]}"
    return [], "unknown hash format"


def detect_algo(h):
    names, note = detect_algos(h)
    return (names[0] if names else None), note


def _hex_target(algo, th):
    if algo == "crc32":
        return (int(th, 16) & 0xFFFFFFFF).to_bytes(4, "big")
    return bytes.fromhex(th)


def build_specs(th, algo_override=None):
    th = th.strip()
    override = (algo_override or "").strip().lower() or None

    if override:
        if override in HEX_ALGOS:
            size = digest_size(override)
            if not _is_hex(th):
                raise ValueError(f"{override.upper()} target is not valid hex")
            if len(th) != size * 2:
                raise ValueError(
                    f"{override.upper()} needs {size * 2} hex chars, got {len(th)}"
                )
            return [("hex", override)], [_hex_target(override, th.lower())], [override], \
                   f"manual override -> {override}"
        if override == "bcrypt":
            if not th.startswith("$2"):
                raise ValueError("bcrypt target must start with $2 (e.g. $2b$...)")
            return [("bcrypt",)], [th], ["bcrypt"], "manual override -> bcrypt"
        if override in CRYPT_ALGOS:
            parsed = _parse_crypt(th)
            if not parsed:
                raise ValueError(f"target is not a valid ${override} hash")
            if parsed[0] != override:
                raise ValueError(f"hash is {parsed[0]}, not {override}")
            return [("crypt", *parsed[:3])], [parsed[3]], [override], \
                   f"manual override -> {override}"
        raise ValueError(
            f"Unsupported algo '{algo_override}'. Available: "
            f"{', '.join(sorted(HEX_ALGOS))}, {', '.join(sorted(CRYPT_ALGOS))}, bcrypt"
        )

    if th.startswith("$"):
        parsed = _parse_crypt(th)
        if parsed:
            algo, salt, rounds, expected = parsed
            extra = f" ({rounds} rounds)" if algo != "md5crypt" else ""
            return [("crypt", algo, salt, rounds)], [expected], [algo], \
                   f"detected {algo}{extra}"
        if th.startswith("$2"):
            return [("bcrypt",)], [th], ["bcrypt"], "detected bcrypt"
        raise ValueError("unsupported/unknown crypt hash format")

    if not _is_hex(th):
        raise ValueError("Could not detect hash type — pass --algo explicitly")
    names = HEX_LENGTH_MAP.get(len(th))
    if not names:
        raise ValueError(f"No known hash type for {len(th)} hex characters")
    specs, targets = [], []
    for name in names:
        specs.append(("hex", name))
        targets.append(_hex_target(name, th.lower()))
    note = (f"ambiguous {len(th)}-hex — trying: {', '.join(names)}"
            if len(names) > 1 else f"{len(th)}-hex -> {names[0]}")
    return specs, targets, list(names), note


def _match(spec, target, cand):
    kind = spec[0]
    if kind == "hex":
        return _hex_digest(spec[1], cand) == target
    if kind == "crypt":
        return _crypt_digest(spec[1], cand, spec[2], spec[3]) == target
    try:
        import bcrypt
    except ImportError:
        return False
    try:
        return bcrypt.checkpw(cand.encode("utf-8", "ignore")[:72], target.encode())
    except Exception:
        return False


def _work_list(task):
    specs, targets, items = task
    tested = 0
    for cand in items:
        tested += 1
        for spec, target in zip(specs, targets):
            if _match(spec, target, cand):
                return spec, cand, tested
    return None, None, tested


def _iter_space(pos_sets, start, count):
    sizes = [len(s) for s in pos_sets]
    n = len(sizes)
    digits = [0] * n
    rem = start
    for i in range(n - 1, -1, -1):
        digits[i] = rem % sizes[i]
        rem //= sizes[i]

    emitted = 0
    while emitted < count:
        yield "".join(pos_sets[i][digits[i]] for i in range(n))
        emitted += 1
        j = n - 1
        while j >= 0:
            digits[j] += 1
            if digits[j] < sizes[j]:
                break
            digits[j] = 0
            j -= 1
        else:
            return


def _work_space(task):
    specs, targets, pos_sets, start, count = task
    tested = 0
    for cand in _iter_space(pos_sets, start, count):
        tested += 1
        for spec, target in zip(specs, targets):
            if _match(spec, target, cand):
                return spec, cand, tested
    return None, None, tested


def _eta(sec):
    if sec < 1:
        return "<1s"
    if sec < 60:
        return f"{sec:.0f}s"
    if sec < 3600:
        return f"{sec / 60:.1f}m"
    if sec < 86400:
        return f"{sec / 3600:.1f}h"
    return f"{sec / 86400:.1f}d"


class _Progress:
    def __init__(self, total):
        self.total = total
        self.t0 = time.time()
        self.last = 0.0

    def __call__(self, tested):
        now = time.time()
        if now - self.last < 0.25:
            return
        self.last = now
        dt = max(0.001, now - self.t0)
        rate = tested / dt
        eta = (self.total - tested) / rate if rate else 0
        line = (f"\r  {CYAN}[*]{RESET} tested {tested:,}/{self.total:,} "
                f"| {rate:,.0f} H/s | ETA {_eta(eta)}   ")
        sys.stdout.write(line)
        sys.stdout.flush()

    def done(self):
        sys.stdout.write("\r" + " " * 78 + "\r")
        sys.stdout.flush()


def _sequential(specs, targets, iterator, total, progress):
    tested = 0
    for cand in iterator:
        tested += 1
        for spec, target in zip(specs, targets):
            if _match(spec, target, cand):
                progress(tested)
                return spec, cand, tested
        if tested % 2048 == 0:
            progress(tested)
    progress(tested)
    return None, None, tested


def _pool_run(worker, tasks, workers, total, progress):
    ctx = multiprocessing.get_context("spawn")
    pool = ctx.Pool(processes=workers)
    tested = 0
    found = (None, None)
    try:
        for spec, cand, cnt in pool.imap_unordered(worker, tasks, chunksize=1):
            tested += cnt
            progress(tested)
            if cand is not None:
                found = (spec, cand)
                break
    except KeyboardInterrupt:
        pool.terminate()
        raise
    finally:
        pool.close()
        pool.terminate()
        pool.join()
    return found[0], found[1], tested


def _crack_dict(specs, targets, words, workers, total, progress, slow):
    single_limit = 300 if slow else 40_000
    if workers <= 1 or total <= single_limit:
        return _sequential(specs, targets, iter(words), total, progress)

    nchunks = min(total, max(workers * 8, 32))
    size = max(1, math.ceil(total / nchunks))
    tasks = [(specs, targets, words[i:i + size]) for i in range(0, total, size)]
    return _pool_run(_work_list, tasks, workers, total, progress)


def _crack_space(specs, targets, length_sets, workers, grand, progress):
    tested_total = 0

    def shift_progress(n):
        progress(tested_total + n)

    for pos_sets in length_sets:
        space = math.prod(len(s) for s in pos_sets)
        if workers <= 1 or space <= 1_000_000:
            spec, cand, tested = _sequential(
                specs, targets, _iter_space(pos_sets, 0, space), space,
                shift_progress,
            )
        else:
            nchunks = max(workers * 32, 64)
            size = max(1, math.ceil(space / nchunks))
            tasks = []
            start = 0
            while start < space:
                count = min(size, space - start)
                tasks.append((specs, targets, tuple(pos_sets), start, count))
                start += count
            spec, cand, tested = _pool_run(
                _work_space, tasks, workers, space, shift_progress,
            )
        tested_total += tested
        if cand is not None:
            return spec, cand, tested_total
    return None, None, tested_total


def _read_wordlist(path):
    words = []
    opener = gzip.open if path.lower().endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w:
                    words.append(w)
    except OSError as e:
        fail(f"Cannot read wordlist: {e}")
        return None
    return list(dict.fromkeys(words))


def _mutations(word):
    outs = {
        word, word.lower(), word.capitalize(), word.upper(), word[::-1],
        word.translate(LEET),
    }
    for suf in DICT_SUFFIXES:
        outs.add(word + suf)
        outs.add(word.capitalize() + suf)
    for suf in ("1", "12", "123", "!", "2024", "2025", "2026"):
        outs.add(word.capitalize() + suf)
        outs.add(word.upper() + suf)
    return outs


def _charset_set(spec):
    if not spec:
        return string.ascii_lowercase + string.digits
    out = []
    i = 0
    while i < len(spec):
        if spec[i] == "?" and i + 1 < len(spec):
            tok = spec[i:i + 2]
            if tok in CHARSET_PRESETS:
                out.extend(CHARSET_PRESETS[tok])
                i += 2
                continue
        out.append(spec[i])
        i += 1
    return "".join(dict.fromkeys(out))


def _mask_positions(mask):
    positions = []
    i = 0
    while i < len(mask):
        ch = mask[i]
        if ch == "?" and i + 1 < len(mask):
            tok = mask[i:i + 2]
            if tok in CHARSET_PRESETS:
                positions.append(CHARSET_PRESETS[tok])
                i += 2
                continue
            fail(f"Unknown mask token '{tok}' (supported: ?l ?u ?d ?s ?a ?h ?x)")
            return None
        positions.append(ch)
        i += 1
    return positions


def hash_crack(target_hash, algo=None, mode="auto", wordlist=None, mask=None,
               charset=None, maxlen=5, rules=False, confirm=True, workers=None):
    th = (target_hash or "").strip()
    section(f"Hash Cracker: {th[:60]}{'...' if len(th) > 60 else ''}")
    if not th:
        fail("Empty hash")
        return None

    try:
        specs, targets, names, note = build_specs(th, algo)
    except ValueError as e:
        fail(str(e))
        return None

    kv("Algorithm", " / ".join(n.upper() for n in names), MAGENTA)
    info(note)

    slow = any(spec[0] in ("crypt", "bcrypt") for spec in specs)
    if slow and any(spec[0] == "bcrypt" for spec in specs):
        try:
            import bcrypt
        except ImportError:
            fail("bcrypt module not installed (pip install bcrypt)")
            return None

    if mode == "auto":
        mode = "dict"
        if mask:
            mode = "mask"
        elif not wordlist:
            rules = True

    if slow and mode in ("brute", "mask"):
        fail(f"{names[0]} is deliberately slow — brute/mask is impractical. Use dictionary mode.")
        return None

    workers = max(1, int(workers or min(32, os.cpu_count() or 4)))
    result = {"hash": th, "algo": names[0], "mode": mode, "plaintext": None}

    if mode == "dict":
        if wordlist:
            words = _read_wordlist(wordlist)
            if words is None:
                return None
            info(f"Wordlist: {len(words):,} entries from {wordlist}")
            if rules:
                words = sorted({m for w in words for m in _mutations(w)})
                info(f"Rules applied -> {len(words):,} candidates")
        else:
            from .crypto_tools import COMMON_PASSWORDS
            base = sorted(COMMON_PASSWORDS)
            info(f"No wordlist — using {len(base)} built-in common passwords")
            if rules:
                words = sorted({m for w in base for m in _mutations(w)})
                info(f"Rules applied -> {len(words):,} candidates")
            else:
                words = base
                warn("Builtin list is tiny — supply a real wordlist (rockyou.txt) via --wordlist")

        total = len(words)
        info(f"Workers: {workers} | Candidates: {total:,}")
        if confirm and not _confirm(f"Run dictionary attack on {total:,} candidates?"):
            info("Aborted")
            return None

        progress = _Progress(total)
        spec, cand, tested = _crack_dict(
            specs, targets, words, workers, total, progress, slow,
        )
        progress.done()
        _finish(th, spec, names, "dictionary", cand, tested, progress.t0)
        result["algo"] = spec[1] if spec and spec[0] == "hex" else (spec[0] if spec else names[0])
        if spec and spec[0] == "crypt":
            result["algo"] = spec[1]
        result["plaintext"] = cand
        result["tested"] = tested
        return result

    if mode in ("brute", "mask"):
        if mode == "brute":
            cs = _charset_set(charset or "?l?d")
            if not cs:
                fail("Empty charset")
                return None
            try:
                maxlen = int(maxlen)
            except (TypeError, ValueError):
                maxlen = 5
            if not (1 <= maxlen <= 16):
                fail("maxlen must be 1-16")
                return None
            kv("Mode", f"brute force, charset '{charset or '?l?d'}' ({len(cs)} chars), maxlen {maxlen}", CYAN)
            length_sets = [(tuple(cs),) * L for L in range(1, maxlen + 1)]
        else:
            if not mask:
                fail("Mask mode requires a mask pattern (e.g. ?l?l?l?d?d?d?d)")
                return None
            pos = _mask_positions(mask.strip())
            if pos is None:
                return None
            pos_sets = tuple([p] if len(p) == 1 else p for p in pos)
            length_sets = [pos_sets]
            kv("Mask", mask, CYAN)
            kv("Keyspace", f"{math.prod(len(s) for s in pos_sets):,}", YELLOW)

        spaces = [math.prod(len(s) for s in pos) for pos in length_sets]
        grand = sum(spaces)
        info(f"Workers: {workers} | Candidates: {grand:,}")
        if grand > 2_000_000_000:
            warn("Keyspace is huge — expect days/years even on many cores. Narrow the mask/charset.")
        elif grand > 50_000_000:
            warn("Large keyspace — this will take a while.")
        if confirm and not _confirm(
            f"Run {'mask' if mode == 'mask' else 'brute-force'} attack on ~{grand:,} candidates?"
        ):
            info("Aborted")
            return None

        progress = _Progress(grand)
        spec, cand, tested = _crack_space(
            specs, targets, length_sets, workers, grand, progress,
        )
        progress.done()
        _finish(th, spec, names, mode, cand, tested, progress.t0)
        result["plaintext"] = cand
        result["tested"] = tested
        if spec and spec[0] == "hex":
            result["algo"] = spec[1]
        return result

    fail(f"Unknown mode '{mode}'")
    return None


def _confirm(question):
    try:
        return prompt(question + " [y/N]").lower().startswith(("y", "д"))
    except Exception:
        return False


def _label(spec, names):
    if not spec:
        return " / ".join(n.upper() for n in names)
    if spec[0] == "hex":
        return spec[1].upper()
    if spec[0] == "crypt":
        return spec[1].upper()
    return spec[0].upper()


def _finish(th, spec, names, mode, found, tested, t0):
    dt = max(0.001, time.time() - t0)
    rate = tested / dt
    print()
    if found is not None:
        ok(f"CRACKED in {_eta(dt)} ({rate:,.0f} H/s, {tested:,} tries)")
        kv("Hash", th, MAGENTA)
        kv("Algorithm", _label(spec, names), CYAN)
        kv("Plaintext", found, GREEN)
    else:
        warn(f"Not found after {tested:,} tries ({rate:,.0f} H/s, {_eta(dt)})")
        if mode == "dict":
            info("Tips: bigger wordlist, --rules, or a mask attack (?l?l?l?d?d?d?d / --mode brute)")
        else:
            info("Tips: wider charset, bigger --maxlen, or a dictionary/wordlist attack")
    ok("Done")


def hash_crack_menu(target_hash):
    th = (target_hash or "").strip()
    detected, note = detect_algos(th)
    algo_override = None
    if not detected:
        info(note)
        algo_override = prompt(
            "Hash algorithm [md5/sha1/sha256/sha512/sha3_256/blake2b/crc32/ntlm/"
            "md5crypt/sha256crypt/sha512crypt/bcrypt]"
        ).strip().lower() or "md5"

    print()
    info("Attack modes:")
    print(f"  {CYAN}[1]{RESET} {WHITE}Dictionary — wordlist file{RESET}")
    print(f"  {CYAN}[2]{RESET} {WHITE}Dictionary — builtin common passwords + rules{RESET}")
    print(f"  {CYAN}[3]{RESET} {WHITE}Brute force — charset + max length{RESET}")
    print(f"  {CYAN}[4]{RESET} {WHITE}Mask attack — e.g. ?l?l?l?d?d?d?d or pass?d?d{RESET}")
    choice = prompt("mode [1-4]")

    mode_map = {"1": "dict", "2": "dict", "3": "brute", "4": "mask"}
    mode = mode_map.get(choice, "dict")

    wordlist = None
    mask = None
    charset = None
    maxlen = 5
    rules = False

    if mode == "dict" and choice == "1":
        wordlist = prompt("path to wordlist (rockyou.txt / .gz)")
        if not wordlist:
            fail("No wordlist path")
            return None
        rules = prompt("apply mutation rules? (y/N)").lower().startswith("y")
    elif mode == "dict":
        rules = True
    elif mode == "brute":
        charset = prompt("charset preset (?l?u?d?s?a?h?x) or literal chars [Enter=?l?d]") or "?l?d"
        try:
            maxlen = int(prompt("max length [Enter=5]") or "5")
        except ValueError:
            maxlen = 5
    elif mode == "mask":
        mask = prompt("mask pattern (e.g. ?l?l?l?d?d?d?d)")

    return hash_crack(
        th, algo=algo_override, mode=mode,
        wordlist=wordlist, mask=mask, charset=charset, maxlen=maxlen,
        rules=rules, confirm=True,
    )
