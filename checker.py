"""Phish Link Checker — core analysis engine.

Inspects a URL for the traits most common in phishing links: lookalike
(typosquat) domains, homograph/punycode tricks, URL shorteners, IP-literal
hosts, suspicious TLDs, plain HTTP, excessive subdomains, "@" tricks and
brand names hidden in subdomains or paths.

No external API or key is needed; everything is computed locally.
Checks are heuristics — a clean result means "no warning signs found",
never "this link is definitely safe".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """One warning sign found in a URL."""

    check: str
    points: int
    detail: str


@dataclass
class Report:
    """The full result of analysing one URL."""

    url: str
    score: int  # 0-100, higher = riskier
    verdict: str  # SAFE / SUSPICIOUS / LIKELY PHISHING
    findings: list[Finding] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

# Well-known brands that phishers imitate. The list is deliberately short
# and focused on brands most phished worldwide and in Nigeria.
BRANDS = (
    "google", "facebook", "instagram", "whatsapp", "telegram", "paypal",
    "amazon", "apple", "microsoft", "netflix", "linkedin", "twitter",
    "binance", "opay", "palmpay", "moniepoint", "kuda", "flutterwave",
    "paystack", "gtbank", "zenithbank", "accessbank", "firstbank", "uba",
    "chase", "wellsfargo", "hsbc", "dhl", "fedex", "gmail", "outlook",
    "yahoo", "airbnb", "booking", "spotify", "tiktok", "coinbase",
)

# URL shorteners hide the real destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shrtco.de", "rebrand.ly", "s.id",
    "shorturl.at", "t.ly", "tiny.cc", "bl.ink", "adf.ly", "soo.gd",
}

# TLDs that appear in a disproportionate share of phishing and spam.
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "fit", "zip", "mov", "tk", "ml",
    "ga", "cf", "gq", "work", "online", "site", "fun", "live", "icu",
    "cyou", "quest", "rest", "bar", "party", "review", "country",
}

# Words phishers put in a URL to create false urgency or trust.
SUSPICIOUS_KEYWORDS = (
    "verify", "verification", "login", "log-in", "signin", "secure",
    "security", "account", "update", "confirm", "suspended", "locked",
    "free", "gift", "winner", "win", "urgent", "limited", "claim",
)

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-fA-F]+(\.0x[0-9a-fA-F]+)*$")

# Corporate/geographic suffixes that legitimately follow a brand name in
# a real domain (accessbankplc.com, firstbanknigeria.com). A domain that
# is just brand + one of these is not a typosquat.
COMMON_SUFFIXES = (
    "plc", "ltd", "limited", "inc", "corp", "corporation", "group",
    "holdings", "nigeria", "ng", "africa", "global", "online",
)


def _is_legit_suffix_variant(candidate: str, brand: str) -> bool:
    """True if the candidate is the brand plus a common suffix."""
    return any(candidate == brand + suffix for suffix in COMMON_SUFFIXES)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insert/delete/substitute), case-insensitive."""
    a, b = a.lower(), b.lower()
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,        # deletion
                current[j - 1] + 1,     # insertion
                previous[j - 1] + (ca != cb),  # substitution
            ))
        previous = current
    return previous[-1]


def registered_domain(host: str) -> str:
    """Best-effort registered domain: the last two labels of the host.

    This is a simplification — a full public-suffix list would be needed
    for cases like co.uk. It is good enough for the checks here and is
    documented as a limit in the README.
    """
    labels = host.lower().strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def _domain_core(host: str) -> str:
    """The registrable part of a host without its TLD ('paypal' in
    'paypal.com', 'paypa1' in 'paypa1-login.xyz')."""
    reg = registered_domain(host)
    return reg.rsplit(".", 1)[0] if "." in reg else reg


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def analyse_url(url: str, display_text: str | None = None) -> Report:
    """Analyse one URL and return a scored Report.

    ``display_text`` is the text a link shows (for example in an email or
    chat message). If it looks like a different domain than the link
    actually points to, that is a strong phishing sign.
    """
    url = url.strip()
    findings: list[Finding] = []

    if not url:
        return Report(url=url, score=0, verdict="SAFE",
                      findings=[], advice=["No URL was given."])

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url  # let users paste bare domains

    try:
        parsed = urlparse(url)
    except ValueError:
        return Report(url=url, score=100, verdict="LIKELY PHISHING",
                      findings=[Finding("unparseable_url", 100,
                                        "The URL could not be parsed.")],
                      advice=["Do not open this link."])

    host = (parsed.hostname or "").lower()
    if not host:
        return Report(url=url, score=100, verdict="LIKELY PHISHING",
                      findings=[Finding("no_host", 100,
                                        "The URL has no host name.")],
                      advice=["Do not open this link."])

    reg = registered_domain(host)
    core = _domain_core(host)
    path_query = (parsed.path + "?" + parsed.query).lower()

    # 1. Plain HTTP — credentials and session tokens travel in clear text.
    if parsed.scheme == "http":
        findings.append(Finding(
            "no_https", 15,
            "The link uses plain HTTP, not HTTPS. Anything you type or "
            "log in with can be read in transit."))

    # 2. The host is an IP address, not a name.
    if _IPV4_RE.match(host) or _HEX_IP_RE.match(host) or ":" in host:
        findings.append(Finding(
            "ip_literal_host", 25,
            f"The host is an IP address ({host}) instead of a domain "
            "name. Legitimate sites almost never link this way."))

    # 3. "@" trick: everything before the last @ is ignored by browsers.
    if "@" in url and parsed.username:
        findings.append(Finding(
            "at_sign_trick", 25,
            "The URL contains '@'. Browsers ignore everything before "
            f"the last '@', so the real destination is '{host}'."))

    # 4. URL shortener hides the destination.
    if reg in SHORTENERS:
        findings.append(Finding(
            "url_shortener", 20,
            "The link is shortened, so the real destination is hidden. "
            "Expand it (for example with a URL expander) before opening."))

    # 5. Suspicious TLD.
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    if tld in SUSPICIOUS_TLDS:
        findings.append(Finding(
            "suspicious_tld", 15,
            f"The domain ends in .{tld}, a TLD that appears in a "
            "disproportionate share of phishing and spam."))

    # 6. Punycode / homograph: non-ASCII or xn-- in the host.
    if host.startswith("xn--") or "xn--" in host or not host.isascii():
        findings.append(Finding(
            "punycode_homograph", 25,
            "The domain uses punycode or non-ASCII characters. Attackers "
            "use lookalike letters (for example Cyrillic 'а' for Latin "
            "'a') to impersonate real brands."))

    # 7. Typosquat: the domain core (or one of its hyphen-separated parts)
    # is 1-2 edits from a known brand.
    candidates = [core] + core.split("-")
    for brand in BRANDS:
        if any(_is_legit_suffix_variant(c, brand) for c in candidates):
            continue
        hit = next((c for c in candidates
                    if 0 < levenshtein(c, brand) <= 2 and len(c) >= 4), None)
        if hit:
            findings.append(Finding(
                "typosquat_brand", 30,
                f"'{hit}' is {levenshtein(hit, brand)} edit(s) away from "
                f"the brand '{brand}' — a classic lookalike domain."))
            break
        # Brand with something glued on, e.g. paypal-secure: only a flag
        # when the extra part itself looks suspicious (a trust word or a
        # digit), so real domains like firstbanknigeria stay clean.
        if core.startswith(brand) and len(core) > len(brand) + 2:
            rest = core[len(brand):]
            if any(word in rest for word in SUSPICIOUS_KEYWORDS) \
                    or any(ch.isdigit() for ch in rest):
                findings.append(Finding(
                    "brand_plus_word", 20,
                    f"The domain starts with the brand '{brand}' but adds "
                    f"extra characters ('{core}'). Real brand domains do "
                    "not look like this."))
                break

    # 8. A brand name in a subdomain of a different domain.
    labels = host.split(".")
    for label in labels[:-2]:
        for brand in BRANDS:
            if brand in label and brand != core:
                findings.append(Finding(
                    "brand_in_subdomain", 25,
                    f"The brand '{brand}' appears in a subdomain of "
                    f"'{reg}', which is not the brand's domain. The real "
                    f"site is '{reg}', not {brand}."))
                break
        else:
            continue
        break

    # 9. Too many subdomains — a hiding tactic.
    if len(labels) > 4:
        findings.append(Finding(
            "excessive_subdomains", 10,
            f"The URL has {len(labels) - 2} subdomains. Long chains of "
            "subdomains are often used to bury the real domain."))

    # 10. Suspicious words in the URL.
    hits = sorted({word for word in SUSPICIOUS_KEYWORDS
                   if word in path_query or word in host})
    if hits:
        findings.append(Finding(
            "suspicious_keywords", 10,
            "The URL contains pressure/trust words commonly used in "
            f"phishing: {', '.join(hits)}."))

    # 11. Very long URL or a host full of hyphens.
    if len(url) > 120:
        findings.append(Finding(
            "long_url", 5,
            f"The URL is {len(url)} characters long. Phishing links are "
            "often padded to hide their real destination."))
    if host.count("-") >= 3:
        findings.append(Finding(
            "hyphenated_host", 5,
            "The host contains many hyphens, a common trait of "
            "lookalike domains (for example paypal-secure-login)."))

    # 12. The displayed text promises a different destination.
    if display_text:
        shown = display_text.strip().lower()
        shown = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", shown)
        shown_host = shown.split("/")[0]
        if shown_host and shown_host != host and "." in shown_host:
            findings.append(Finding(
                "mismatched_display_text", 40,
                f"The link claims to go to '{shown_host}' but actually "
                f"points to '{host}'. This is one of the strongest "
                "phishing signs."))

    score = min(100, sum(f.points for f in findings))
    verdict = _verdict(score)
    return Report(url=url, score=score, verdict=verdict,
                  findings=findings, advice=_advice(verdict))


def _verdict(score: int) -> str:
    if score >= 50:
        return "LIKELY PHISHING"
    if score >= 20:
        return "SUSPICIOUS"
    return "SAFE"


def _advice(verdict: str) -> list[str]:
    if verdict == "LIKELY PHISHING":
        return [
            "Do not open this link.",
            "If it arrived by email, SMS or WhatsApp, report it as spam "
            "and delete it.",
            "If you already opened it, do not enter any password or code, "
            "and change the password of the account it pretended to be.",
        ]
    if verdict == "SUSPICIOUS":
        return [
            "Do not log in through this link.",
            "Type the organisation's address yourself, or use its official "
            "app, instead of following the link.",
        ]
    return [
        "No warning signs were found, but stay alert: even a clean-looking "
        "link can be unsafe if it came from an unexpected message.",
        "When in doubt, reach the site by typing its address yourself.",
    ]
