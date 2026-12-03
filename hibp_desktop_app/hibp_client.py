"""
Have I Been Pwned (Pwned Passwords v3) API Client.

Implements privacy-preserving password breach lookups using:
1. k-Anonymity: Only the first 5 hex characters of the SHA-1 or NTLM hash are transmitted.
2. Response Padding (`Add-Padding: true`): Prevents side-channel response-size fingerprinting;
   synthetic entries with count `0` are discarded locally.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import math
import string
import struct
import time
import urllib.error
import urllib.request

HIBP_RANGE_API_BASE = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "PwnedGuard-Desktop-Checker/1.0 (Educational Security Exercise)"


@dataclass(frozen=True)
class EntropyReport:
    length: int
    pool_size: int
    entropy_bits: float
    strength_label: str


@dataclass(frozen=True)
class PwnedCheckResult:
    is_pwned: bool
    breach_count: int
    hash_mode: str
    full_hash: str
    prefix_sent: str
    suffix_kept_local: str
    api_url: str
    padding_enabled: bool
    total_candidates_returned: int
    padded_entries_filtered: int
    elapsed_ms: float
    entropy: EntropyReport
    severity: str
    recommendation: str


def _left_rotate(value: int, shift: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _md4_bytes(data: bytes) -> bytes:
    """Pure-Python RFC 1320 MD4 implementation so NTLM works on OpenSSL 3+ without legacy providers."""
    msg = bytearray(data)
    orig_len_bits = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for chunk_offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[chunk_offset : chunk_offset + 64])
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        s1 = (3, 7, 11, 19)
        for i in range(16):
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            k = i
            a = _left_rotate((a + f + x[k]) & 0xFFFFFFFF, s1[i % 4])
            a, b, c, d = d, a, b, c

        # Round 2
        s2 = (3, 5, 9, 13)
        r2_order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for i in range(16):
            f = (b & c) | (b & d) | (c & d)
            k = r2_order[i]
            a = _left_rotate((a + f + x[k] + 0x5A827999) & 0xFFFFFFFF, s2[i % 4])
            a, b, c, d = d, a, b, c

        # Round 3
        s3 = (3, 9, 11, 15)
        r3_order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            f = b ^ c ^ d
            k = r3_order[i]
            a = _left_rotate((a + f + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s3[i % 4])
            a, b, c, d = d, a, b, c

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def sha1_hex(password: str) -> str:
    """Return uppercase 40-char SHA-1 hex digest of UTF-8 password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def ntlm_hex(password: str) -> str:
    """Return uppercase 32-char NTLM (MD4 over UTF-16LE) hex digest of password."""
    return _md4_bytes(password.encode("utf-16-le")).hex().upper()


def estimate_entropy(password: str) -> EntropyReport:
    """Calculate local character-space entropy estimate without transmitting anything."""
    if not password:
        return EntropyReport(length=0, pool_size=0, entropy_bits=0.0, strength_label="Empty")

    has_lower = any(ch in string.ascii_lowercase for ch in password)
    has_upper = any(ch in string.ascii_uppercase for ch in password)
    has_digit = any(ch in string.digits for ch in password)
    has_symbol = any(
        ch not in string.ascii_letters and ch not in string.digits for ch in password
    )

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 33
    pool = max(pool, 1)

    bits = round(len(password) * math.log2(pool), 1)
    if bits < 36:
        label = "Very Weak"
    elif bits < 55:
        label = "Weak"
    elif bits < 75:
        label = "Moderate"
    elif bits < 100:
        label = "Strong"
    else:
        label = "Very Strong"

    return EntropyReport(
        length=len(password),
        pool_size=pool,
        entropy_bits=bits,
        strength_label=label,
    )


def _classify_severity(breach_count: int, entropy: EntropyReport) -> tuple[str, str]:
    if breach_count == 0:
        if entropy.entropy_bits < 55:
            return (
                "UNBREACHED_WEAK",
                "Not found in known breaches yet, but entropy is low. Consider using a 14+ character passphrase.",
            )
        return (
            "SAFE",
            "Not found in Have I Been Pwned's breached password corpus and has solid local complexity.",
        )
    if breach_count >= 10_000:
        return (
            "CRITICAL",
            "Critically compromised! Appears in common credential-stuffing wordlists. Replace immediately everywhere.",
        )
    if breach_count >= 100:
        return (
            "HIGH",
            "Heavily exposed in public data breaches. Never use this password on any account.",
        )
    return (
        "MODERATE",
        "Exposed in at least one real-world data breach. Rotate this password and use a password manager.",
    )


def check_password_pwned(
    password: str,
    mode: str = "sha1",
    use_padding: bool = True,
    timeout: float = 10.0,
) -> PwnedCheckResult:
    """
    Check whether `password` appears in the Have I Been Pwned Pwned Passwords database.

    Raises:
        ValueError: If password is empty or mode is invalid.
        ConnectionError: If the HIBP API cannot be reached or returns a bad status.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"sha1", "ntlm"}:
        raise ValueError(f"Unsupported hash mode: {mode!r}. Expected 'sha1' or 'ntlm'.")

    full_hash = sha1_hex(password) if normalized_mode == "sha1" else ntlm_hex(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]

    url = f"{HIBP_RANGE_API_BASE}{prefix}"
    if normalized_mode == "ntlm":
        url += "?mode=ntlm"

    headers = {
        "User-Agent": USER_AGENT,
    }
    if use_padding:
        headers["Add-Padding"] = "true"

    request = urllib.request.Request(url, headers=headers, method="GET")
    start_ns = time.perf_counter_ns()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise ConnectionError(f"HIBP API returned HTTP {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise ConnectionError(f"Network error contacting HIBP API: {exc.reason}") from exc

    elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 1)
    if status != 200:
        raise ConnectionError(f"Unexpected HTTP status {status} from HIBP API.")

    total_candidates = 0
    padded_filtered = 0
    matched_count = 0

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        candidate_suffix, count_str = line.split(":", 1)
        candidate_suffix = candidate_suffix.strip().upper()
        try:
            count = int(count_str.strip())
        except ValueError:
            continue

        total_candidates += 1
        if count == 0:
            padded_filtered += 1
            continue

        if hmac.compare_digest(candidate_suffix, suffix):
            matched_count = count

    entropy = estimate_entropy(password)
    severity, recommendation = _classify_severity(matched_count, entropy)

    return PwnedCheckResult(
        is_pwned=matched_count > 0,
        breach_count=matched_count,
        hash_mode=normalized_mode.upper(),
        full_hash=full_hash,
        prefix_sent=prefix,
        suffix_kept_local=suffix,
        api_url=url,
        padding_enabled=use_padding,
        total_candidates_returned=total_candidates,
        padded_entries_filtered=padded_filtered,
        elapsed_ms=elapsed_ms,
        entropy=entropy,
        severity=severity,
        recommendation=recommendation,
    )
