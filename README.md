# Phish Link Checker

Check a link for phishing warning signs **before** you click it — no
account, no API key, nothing sent to any service.

## The problem

Most phishing arrives as a link: a message claims your bank account is
locked, a delivery failed, or you won a prize, and the link leads to a
page that looks exactly like the real one. The tricks are usually in
the URL itself — a lookalike domain (`paypa1.com` instead of
`paypal.com`), a brand name buried in a subdomain, a shortened link
hiding the destination, or link text that promises one site and points
to another.

This tool reads the URL and flags those traits, with a plain-English
explanation for each one.

## What it checks

| Check | Example |
| --- | --- |
| Typosquat / lookalike domain | `paypa1.com`, `faceb00k.com` (1–2 edits from a known brand) |
| Brand + extra word | `paypal-secure-login.com` |
| Brand in subdomain | `paypal.com.verify-account.xyz` |
| Punycode / homograph | `xn--pple-43d.com` (lookalike letters) |
| URL shortener | `bit.ly`, `tinyurl.com` hide the destination |
| IP-literal host | `http://192.168.0.10/login` |
| `@` trick | `google.com@evil.example` |
| Plain HTTP | credentials travel in clear text |
| Suspicious TLD | `.xyz`, `.top`, `.click`, … |
| Excessive subdomains | long chains bury the real domain |
| Suspicious keywords | `verify`, `suspended`, `free`, `winner` |
| Mismatched display text | link says `paypal.com`, points elsewhere |

Scores run 0–100: **SAFE** (0–19), **SUSPICIOUS** (20–49),
**LIKELY PHISHING** (50+). A clean result means "no warning signs
found" — never "this link is definitely safe".

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/CyberObiX/phish-link-checker.git
cd phish-link-checker
```

## Run

**Command line:**

```bash
python cli.py https://www.google.com
python cli.py https://paypa1-secure-login.xyz/verify --display-text paypal.com
python cli.py https://bit.ly/3example --json
```

**Interactive mode:**

```bash
python cli.py --interactive
```

**Web UI:**

```bash
python app.py
# open http://127.0.0.1:8001
```

## Example

```bash
$ python cli.py https://paypa1-secure-login.xyz/verify

https://paypa1-secure-login.xyz/verify
Verdict: LIKELY PHISHING  (score 55/100)
============================================================
[15 pts] suspicious_tld
         The domain ends in .xyz, a TLD that appears in a disproportionate
         share of phishing and spam.
[30 pts] typosquat_brand
         'paypa1' is 1 edit(s) away from the brand 'paypal' — a classic
         lookalike domain.
[10 pts] suspicious_keywords
         The URL contains pressure/trust words commonly used in phishing:
         login, secure, verify.

What to do:
  - Do not open this link.
  - If it arrived by email, SMS or WhatsApp, report it as spam and
    delete it.
  - If you already opened it, do not enter any password or code, and
    change the password of the account it pretended to be.
```

## Project structure

```
phish-link-checker/
├── checker.py             # analysis engine (Levenshtein, brand lists, checks)
├── cli.py                 # command-line interface
├── app.py                 # web UI (stdlib http.server)
└── tests/
    └── test_checker.py
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Screenshots

<!-- Add screenshots of the web UI here. -->

## Notes and limits

- The brand list is a short, curated set of the most-impersonated
  brands. A phishing domain imitating a brand not on the list will not
  trigger the typosquat check — the other checks still apply.
- The registered domain is computed as the last two labels of the host.
  A full public-suffix list would be more accurate for cases like
  `co.uk`; this simplification is documented and is fine for a checker
  of this size.
- URL shorteners are flagged, not followed: expanding a shortened link
  would require fetching it, which would contact the destination.

## License

MIT — see [LICENSE](LICENSE).
