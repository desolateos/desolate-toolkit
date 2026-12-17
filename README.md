# desolate-toolkit

Console OSINT, pentest and crypto toolkit by me: **@desolateos**.  
38 tools in one pink terminal UI — usable as an interactive menu or straight from the command line. No tokens or paid API keys are required for the core feature set.

## Screenshots

![Main menu](main-menu.png)

![Hash cracker](hash-cracker.png)

![Credits](credits.png)

## Highlights

- **Discord OSINT** — invite inspector (guild, inviter, boosts, vanity URL), snowflake user lookup, bot metadata + OAuth2 invite links, read-only webhook check.
- **GitHub OSINT** — real email finder that surfaces the latest commit email and ranks real mailboxes behind a username or repository, commit-email extraction, profile and repo analyzers.
- **Network & web OSINT** — IP/ASN geolocation, DNS-over-HTTPS records (incl. SPF/DMARC), RDAP/WHOIS, Certificate Transparency subdomains, HTTP headers + SSL audit, reverse IP, DNSBL checks.
- **Identity OSINT** — email recon (MX, SPF, DMARC, Gravatar, GitHub commits, HIBP), username hunter across 20 platforms, phone number parser, leak/breach lookup, infostealer-log check, Instagram, genderize, Hunter.io and numlookupapi integrations.
- **Pentest & recon** — multi-threaded TCP port scanner with banner grabbing, ping, CIDR sweep, traceroute, MAC vendor lookup, CIDR calculator.
- **Crypto & analysis (offline)** — hash identifier, password strength/entropy, JWT decoder, file/text hasher, Base64/URL/Hex codecs and a multi-core hash cracker (MD5, SHA-1/2/3, BLAKE2, CRC32, NTLM, `$1$`/`$5$`/`$6$` crypt, bcrypt).
- **Bundled wordlists** — two 10k password lists from SecLists are included in [`wordlists/`](wordlists/) for the hash cracker.

## Tools

Menu numbers restart inside each category; the `#` column shows the number you type in the interactive submenu.

## Installation

Requires Python 3.9+.

```bash
git clone https://github.com/desolateos/desolate-toolkit.git
cd desolate-toolkit
python -m pip install -r requirements.txt
python desolateos.py
```


### Hash cracking

```bash
# quick check against the bundled 10k wordlist (MD5 of "hello")
python desolateos.py crack 5d41402abc4b2a76b9719d911017c592 --wordlist wordlists/10k-most-common.txt

# mutations + second bundled list
python desolateos.py crack 5d41402abc4b2a76b9719d911017c592 --wordlist wordlists/xato-net-10-million-passwords-10000.txt --rules

# brute force / mask / forced algorithm / worker count
python desolateos.py crack 5d41402abc4b2a76b9719d911017c592 --mode brute --charset "?l?d" --maxlen 5 --yes
python desolateos.py crack 5d41402abc4b2a76b9719d911017c592 --mode mask --mask "?l?l?l?l?d?d" --yes
python desolateos.py crack '$6$salt$hash...' --algo sha512crypt --wordlist big-list.txt.gz --jobs 8 --yes
```

Supported algorithms: `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3_256`, `sha3_512`, `blake2s`, `blake2b`, `crc32`, `ntlm`, `md5crypt`, `sha256crypt`, `sha512crypt`, `bcrypt` (bcrypt needs the optional `bcrypt` package). Plain `.txt` and `.gz` wordlists work. Ambiguous hex lengths (32/64 chars) are tested against every plausible algorithm in a single pass.

### Self-test

```bash
python selftest.py                        # all 38 tools with safe sample input
python selftest.py --fast                 # skip slow network tests
python selftest.py --only=github,hash     # selected tests only
```

## Responsible use

This tool is for **authorized security research, defensive analysis, investigative journalism and education**, using publicly available sources only. Port scanning, ping sweeps, traceroutes and DNSBL lookups must only be run against systems you own or have explicit written permission to test. Breach and infostealer lookups should be limited to your own accounts or cases you are legally handling. The author assumes no liability for misuse.

## Project layout

```text
desolateos/
├── desolateos.py            # entry point: interactive menu + CLI
├── desolateos_pkg/
│   ├── ui.py                # ANSI theme, banner, menus
│   ├── utils.py             # HTTP session, validators, report export
│   ├── discord_tools.py     # Discord OSINT
│   ├── github_tools.py      # GitHub OSINT
│   ├── network_tools.py     # IP, DNS, RDAP, CT, HTTP/SSL
│   ├── identity_tools.py    # email, username, phone
│   ├── osint_extra.py       # breach, stealer, Instagram, genderize, Hunter, NumLookup
│   ├── pentest_tools.py     # port scan, ping, sweep, traceroute, MAC, CIDR
│   ├── crypto_tools.py      # hash ID, password strength, JWT, codecs
│   └── hash_cracker.py      # dictionary / brute / mask cracker
├── wordlists/               # bundled 10k lists + SecLists license
├── selftest.py              # smoke test for all 38 tools
├── setup.py
├── requirements.txt
├── start.bat
└── LICENSE
```

## License

MIT © 2026 @desolateos
