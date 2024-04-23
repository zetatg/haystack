#!/usr/bin/env python3
"""haystack: a strong password and passphrase generator.

Hide your secret in a haystack too big to search.

All randomness comes from Python's `secrets` module (the OS's
cryptographically secure generator), never from `random`.
"""

from __future__ import annotations

import argparse
import math
import secrets
import string
import sys
from pathlib import Path

__version__ = "1.0.0"

# --- Character sets -------------------------------------------------------
LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
# Leaves out quotes, backslash and space, which some sites reject.
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"

# --- Limits and defaults --------------------------------------------------
MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH = 12, 256, 24
MIN_WORDS, MAX_WORDS, DEFAULT_WORDS = 4, 20, 8
MAX_COUNT = 100

WORDLIST_PATH = Path(__file__).with_name("wordlist.txt")


# --- Core generators ------------------------------------------------------
def charset(symbols: bool = True) -> str:
    """Return every character a password may contain."""
    return LOWER + UPPER + DIGITS + (SYMBOLS if symbols else "")


def generate_password(length: int = DEFAULT_LENGTH, symbols: bool = True) -> str:
    """Random password containing at least one char from every enabled class."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")

    groups = [LOWER, UPPER, DIGITS] + ([SYMBOLS] if symbols else [])
    pool = charset(symbols)

    # One guaranteed character per class, the rest from the full pool.
    chars = [secrets.choice(group) for group in groups]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]

    # Secure shuffle so the guaranteed characters land in random positions.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def load_wordlist(path: Path = WORDLIST_PATH) -> list[str]:
    """Read the bundled wordlist (one lowercase word per line, no duplicates)."""
    words = [w.strip() for w in path.read_text(encoding="utf-8").splitlines() if w.strip()]
    return sorted(set(words))


def generate_passphrase(
    words: int = DEFAULT_WORDS,
    separator: str = "-",
    capitalize: bool = True,
    number: bool = True,
    wordlist: list[str] | None = None,
) -> str:
    """Random words joined by `separator`, e.g. `Tundra-Velvet-Orbit-...-42`."""
    if not MIN_WORDS <= words <= MAX_WORDS:
        raise ValueError(f"words must be between {MIN_WORDS} and {MAX_WORDS}")

    pool = wordlist if wordlist is not None else load_wordlist()
    picked = [secrets.choice(pool) for _ in range(words)]
    if capitalize:
        picked = [w.capitalize() for w in picked]
    if number:
        # Many sites demand a digit; two random digits also add ~6.6 bits.
        picked.append(f"{secrets.randbelow(100):02d}")
    return separator.join(picked)


# --- Strength -------------------------------------------------------------
def password_entropy(length: int, symbols: bool = True) -> float:
    """Approximate entropy in bits of a random password."""
    return length * math.log2(len(charset(symbols)))


def passphrase_entropy(words: int, wordlist_size: int, number: bool = True) -> float:
    """Entropy in bits of a random passphrase."""
    bits = words * math.log2(wordlist_size)
    return bits + (math.log2(100) if number else 0)


def strength_label(bits: float) -> str:
    """Plain-language rating for a given entropy."""
    if bits < 60:
        return "weak"
    if bits < 80:
        return "fair"
    if bits < 100:
        return "strong"
    return "very strong"


# --- Command line ---------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="haystack",
        description="Generate strong passwords and passphrases. "
        "Run with no arguments for interactive mode.",
    )
    parser.add_argument("-l", "--length", type=int, default=DEFAULT_LENGTH,
                        help=f"password length ({MIN_LENGTH}-{MAX_LENGTH}, default {DEFAULT_LENGTH})")
    parser.add_argument("-n", "--count", type=int, default=1,
                        help=f"how many to generate (1-{MAX_COUNT}, default 1)")
    parser.add_argument("--no-symbols", action="store_true",
                        help="letters and digits only, for sites that reject symbols")
    parser.add_argument("-p", "--passphrase", action="store_true",
                        help="generate a word-based passphrase instead")
    parser.add_argument("-w", "--words", type=int, default=DEFAULT_WORDS,
                        help=f"passphrase word count ({MIN_WORDS}-{MAX_WORDS}, default {DEFAULT_WORDS})")
    parser.add_argument("-s", "--separator", default="-",
                        help="passphrase separator (default '-')")
    parser.add_argument("--plain", action="store_true",
                        help="passphrase without capitals or the trailing number")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="print only the secrets, one per line (for scripts)")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def ask_int(prompt: str, low: int, high: int, default: int) -> int:
    """Prompt until the user enters a number in range (Enter = default)."""
    while True:
        raw = input(f"{prompt} ({low}-{high}, Enter for {default}): ").strip()
        if not raw:
            return default
        if raw.isdigit() and low <= int(raw) <= high:
            return int(raw)
        print(f"  Enter a whole number from {low} to {high}.")


def interactive() -> list[str]:
    """Turn the questions into argv so both modes share one code path."""
    print(f"haystack {__version__}\n")
    mode = input("Password or passphrase? [P/w] (Enter for password): ").strip().lower()
    if mode.startswith("w"):
        words = ask_int("Number of words", MIN_WORDS, MAX_WORDS, DEFAULT_WORDS)
        return ["--passphrase", "--words", str(words)]
    length = ask_int("Password length", MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH)
    return ["--length", str(length)]


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
        if not argv and sys.stdin.isatty():
            try:
                argv = interactive()
            except (KeyboardInterrupt, EOFError):
                print()
                return 130

    parser = build_parser()
    args = parser.parse_args(argv)

    if not 1 <= args.count <= MAX_COUNT:
        parser.error(f"--count must be between 1 and {MAX_COUNT}")

    try:
        if args.passphrase:
            wordlist = load_wordlist()
            secrets_out = [
                generate_passphrase(args.words, args.separator,
                                    capitalize=not args.plain, number=not args.plain,
                                    wordlist=wordlist)
                for _ in range(args.count)
            ]
            bits = passphrase_entropy(args.words, len(wordlist), number=not args.plain)
        else:
            symbols = not args.no_symbols
            secrets_out = [generate_password(args.length, symbols) for _ in range(args.count)]
            bits = password_entropy(args.length, symbols)
    except ValueError as err:
        parser.error(str(err))
    except FileNotFoundError:
        parser.error(f"wordlist not found: {WORDLIST_PATH}")

    print("\n".join(secrets_out))
    if not args.quiet:
        print(f"\nStrength: ~{bits:.0f} bits ({strength_label(bits)})", file=sys.stderr)
        print("Save it in your password manager, then clear this window.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
