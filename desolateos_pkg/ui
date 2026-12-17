import ctypes
import os
import re
import subprocess
import sys

if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def clean_text(value):
    return _CTRL_RE.sub("", str(value))


def _enable_ansi():
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                return True
    except Exception:
        pass
    return False

_ANSI_ACTIVE = _enable_ansi()
if not _ANSI_ACTIVE:
    try:
        import colorama
        colorama.init(autoreset=True)
    except ImportError:
        pass

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

PINK = "\033[38;5;198m"
HOT_PINK = "\033[38;5;205m"
ROSE = "\033[38;5;168m"
SAKURA = "\033[38;5;218m"
BLUSH = "\033[38;5;219m"
CRIMSON_PINK = "\033[38;5;161m"
MAUVE = "\033[38;5;139m"
PINK_WHITE = "\033[38;5;225m"

CYAN = SAKURA
BLUE = HOT_PINK
MAGENTA = PINK
VIOLET = BLUSH
GREEN = PINK
YELLOW = ROSE
RED = CRIMSON_PINK
WHITE = PINK_WHITE
GREY = MAUVE

GRADIENT = [
    "\033[38;5;197m",
    "\033[38;5;198m",
    "\033[38;5;205m",
    "\033[38;5;211m",
    "\033[38;5;218m",
    "\033[38;5;225m",
]

ASCII_LETTERS = {
    "D": [
        "███████╗ ",
        "██╔══██╗ ",
        "██║  ██║ ",
        "██║  ██║ ",
        "██████╔╝ ",
        "╚═════╝  ",
    ],
    "E": [
        "███████╗ ",
        "██╔════╝ ",
        "█████╗   ",
        "██╔══╝   ",
        "███████╗ ",
        "╚══════╝  ",
    ],
    "S": [
        "███████╗ ",
        "██╔════╝ ",
        "███████╗ ",
        "╚════██║ ",
        "███████║ ",
        "╚══════╝  ",
    ],
    "O": [
        " ██████╗ ",
        "██╔═══██╗",
        "██║   ██║",
        "██║   ██║",
        "╚██████╔╝",
        " ╚═════╝ ",
    ],
    "L": [
        "██╗      ",
        "██║      ",
        "██║      ",
        "██║      ",
        "███████╗ ",
        "╚══════╝  ",
    ],
    "A": [
        " █████╗  ",
        "██╔══██╗ ",
        "███████║ ",
        "██╔══██║ ",
        "██║  ██║ ",
        "╚═╝  ╚═╝  ",
    ],
    "T": [
        "████████╗",
        "╚══██╔══╝",
        "   ██║   ",
        "   ██║   ",
        "   ██║   ",
        "   ╚═╝   ",
    ],
}


def clear_screen():
    if not sys.stdout.isatty():
        return
    if _ANSI_ACTIVE:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
        return
    try:
        cmd = ["cmd", "/c", "cls"] if os.name == "nt" else ["clear"]
        subprocess.run(cmd, stdout=sys.stdout, stderr=subprocess.DEVNULL, check=False)
    except OSError:
        pass


def print_banner(subtitle="♡ OSINT · pentest · recon · crypto utils ♡"):
    word = "DESOLATEOS"
    rows = ["".join(ASCII_LETTERS[ch][r] for ch in word) for r in range(6)]
    print()
    print(f"  {PINK}✿{BLUSH}───────────────────────────────────────────────────────────────{PINK}✿{RESET}")
    for i, row in enumerate(rows):
        print(f"  {BOLD}{GRADIENT[i % len(GRADIENT)]}{row}{RESET}")
    print()
    print(f"  {BLUSH}{' ' * 20}♡ Tool by {BOLD}{PINK}@desolateos{RESET}{BLUSH} ♡{RESET}")
    print(f"  {SAKURA}{' ' * 8}{subtitle}{RESET}")
    print(f"  {PINK}✿{BLUSH}───────────────────────────────────────────────────────────────{PINK}✿{RESET}")
    print()


def section(title):
    title = clean_text(title)
    bar = "─" * max(10, 62 - len(title))
    print(f"\n  {BOLD}{PINK}✿── {HOT_PINK}{title} {PINK}{bar}{RESET}\n")


def kv(label, value, color=CYAN, width=18):
    if value is None or value == "":
        value = "N/A"
    else:
        value = clean_text(value)
    print(f"  {MAUVE}│{RESET} {BOLD}{color}{label:<{width}}{RESET}{BLUSH}:{RESET} {PINK_WHITE}{value}{RESET}")


def ok(msg):
    print(f"  {BOLD}{PINK}[+]{RESET} {PINK_WHITE}{clean_text(msg)}{RESET}")


def info(msg):
    print(f"  {SAKURA}[*]{RESET} {BLUSH}{clean_text(msg)}{RESET}")


def warn(msg):
    print(f"  {ROSE}[~]{RESET} {SAKURA}{clean_text(msg)}{RESET}")


def fail(msg):
    print(f"  {BOLD}{CRIMSON_PINK}[-]{RESET} {ROSE}{clean_text(msg)}{RESET}")


def prompt(text="Enter value"):
    try:
        return clean_text(
            input(
                f"  {BOLD}{BLUSH}╭──({PINK}♡ desolateos ♡{BLUSH})-[{SAKURA}{text}{BLUSH}]\n"
                f"  {BLUSH}╰─{BOLD}{HOT_PINK}✿>{RESET} "
            )
        ).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def pause():
    try:
        input(f"\n  {MAUVE}Press Enter to return to menu...{RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def _menu_frame(header, sections, footer=None):
    b = f"{BOLD}{PINK}"
    d = f"{MAUVE}─"
    t = f"{BOLD}{SAKURA}"
    n = f"{BOLD}{HOT_PINK}"
    lbl = f"{PINK_WHITE}"
    r = RESET

    top = f"  {b}╭{'─' * 62}╮{r}"
    sep = f"  {b}├{d * 62}┤{r}"
    bot = f"  {b}╰{'─' * 62}╯{r}"

    def head(title):
        max_len = 56
        if len(title) > max_len:
            title = title[:max_len - 1] + "…"
        visible = 2 + len(title) + 4
        inner = f"  {t}✧ {title} ✧{r}" + " " * max(0, 62 - visible)
        print(f"  {b}│{r}{inner}{b}│{r}")

    def row(*pairs):
        cells = [f"{n}[{num}]{r} {lbl}{label:<24}{r}" for num, label in pairs]
        inner = "  " + "".join(cells)
        visible = 2 + sum(len(num) + 27 for num, _ in pairs)
        inner += " " * max(0, 62 - visible)
        print(f"  {b}│{r}{inner}{b}│{r}")

    print(top)
    head(header)
    print(sep)
    for title, items in sections:
        if title:
            head(title)
            print(sep)
        for i in range(0, len(items), 2):
            row(*items[i:i + 2])
        print(sep)
    if footer:
        row(*footer)
    print(bot)
    print()


def print_main_menu():
    _menu_frame("MAIN MENU", [
        ("CATEGORIES", [
            ("1", "OSINT Tools"),
            ("2", "Pentest & Crypto"),
            ("3", "Exit"),
            ("C", "Credits"),
        ]),
    ])


def print_category_menu(title, sections):
    _menu_frame(title, sections, footer=(("0", "Back to main menu"),))


def print_credits():
    from . import __version__

    clear_screen()
    print_banner()
    print(f"  {BOLD}{PINK}✧ CREDITS ✧{RESET}\n")
    kv("Tool", "desolateos")
    kv("Author", "@desolateos", MAGENTA)
    kv("Version", __version__, CYAN)
    kv("License", "MIT")
    kv("Description", "OSINT, pentest & crypto toolkit")
    kv("Created by", "@desolateos", MAGENTA)
    print()
    print(f"  {BLUSH}♡ Made by {BOLD}{PINK}desolateos{RESET}{BLUSH} ♡{RESET}")
    print()


def print_sub_banner(title, desc=""):
    clear_screen()
    print_banner()
    print(f"  {BOLD}{PINK}▶ {HOT_PINK}{title}{RESET}")
    if desc:
        print(f"  {SAKURA}  {desc}{RESET}")
    print()
