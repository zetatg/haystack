# haystack

**Hide your secret in a haystack too big to search.**

A small, dependency-free command-line generator for strong passwords and
passphrases. Every character and word comes from Python's
[`secrets`](https://docs.python.org/3/library/secrets.html) module, the
operating system's cryptographically secure random generator, never from
the predictable `random` module.

```
$ python haystack.py
haystack 1.0.0

Password or passphrase? [P/w] (Enter for password):
Password length (12-256, Enter for 24):
q8}Rm#2ZvT_ok!Lp@4Nw7c;E

Strength: ~155 bits (very strong)
```

## Features

- **Passwords** with at least one lowercase letter, uppercase letter, digit
  and symbol, shuffled into random positions
- **Passphrases** like `Tundra-Velvet-Orbit-Cedar-Maple-Ivory-Lunar-Comet-42`,
  easier to type on a phone or read out loud
- **Strength estimate** in bits of entropy for every result
- **Interactive mode** when run with no arguments; **flags** for scripts
- **Site-friendly** symbols: no quotes, backslashes or spaces, which some
  sites reject; `--no-symbols` for the ones that reject everything else
- **No dependencies**: Python 3.9+ standard library only

## Install

```bash
git clone https://github.com/zetatg/haystack.git
cd haystack
python haystack.py
```

`wordlist.txt` must stay in the same folder as `haystack.py`.

## Usage

```bash
python haystack.py                     # interactive
python haystack.py -l 32               # one 32-character password
python haystack.py -l 20 -n 5          # five 20-character passwords
python haystack.py --no-symbols        # letters and digits only
python haystack.py -p                  # 8-word passphrase
python haystack.py -p -w 6 -s .        # 6 words separated by dots
python haystack.py -p --plain          # lowercase words, no trailing number
python haystack.py -q -n 3             # secrets only, nothing else printed
```

| Flag | Meaning | Default |
| --- | --- | --- |
| `-l`, `--length` | Password length (12-256) | 24 |
| `-n`, `--count` | How many to generate (1-100) | 1 |
| `--no-symbols` | Letters and digits only | off |
| `-p`, `--passphrase` | Passphrase instead of password | off |
| `-w`, `--words` | Passphrase word count (4-20) | 8 |
| `-s`, `--separator` | Passphrase separator | `-` |
| `--plain` | No capitals or trailing number | off |
| `-q`, `--quiet` | Print only the secrets | off |

The strength line goes to stderr, so `-q` or a pipe gives you clean output.

## How strong is it?

Entropy measures how many guesses an attacker would need: every extra bit
doubles the work. Around 80 bits is out of reach for any attacker today;
100+ bits is beyond any foreseeable one.

| Setting | Entropy |
| --- | --- |
| 16-char password | ~104 bits |
| 24-char password (default) | ~155 bits |
| 32-char password | ~207 bits |
| 6-word passphrase | ~69 bits |
| 8-word passphrase (default) | ~89 bits |
| 10-word passphrase | ~110 bits |

Passphrases use the bundled list of about 1,300 common, easy-to-spell
English words (about 10.4 bits per word, plus about 6.6 bits for the
two-digit number).

## Good habits

- Use a **different** password for every account.
- Store them in a password manager, not in notes or chats.
- Turn on two-factor login with an authenticator app or passkey, not SMS.
- A long password does not protect you from phishing: check the address
  before you type it.

## Tests

```bash
python -m unittest -v
```

## License

[MIT](LICENSE)
