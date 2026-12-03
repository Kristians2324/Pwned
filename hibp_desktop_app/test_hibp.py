"""Unit and live-integration tests for the Have I Been Pwned client."""

from hibp_client import check_password_pwned, estimate_entropy, ntlm_hex, sha1_hex


def test_sha1_and_ntlm_known_vectors() -> None:
    # Known SHA-1 for "P@ssw0rd"
    assert sha1_hex("P@ssw0rd") == "21BD12DC183F740EE76F27B78EB39C8AD972A757"
    # Known NTLM (MD4 of UTF-16LE) for "Password" -> A4F49C406510BDCAB6824EE7C30FD852
    assert ntlm_hex("Password") == "A4F49C406510BDCAB6824EE7C30FD852"
    # Empty NTLM vector -> 31D6CFE0D16AE931B73C59D7E0C089C0
    assert ntlm_hex("") == "31D6CFE0D16AE931B73C59D7E0C089C0"


def test_entropy_estimator() -> None:
    weak = estimate_entropy("123456")
    strong = estimate_entropy("K9#mP7$vQ2!xL8@zR5&wN4")
    assert weak.entropy_bits < 30
    assert strong.entropy_bits > 120
    assert strong.strength_label == "Very Strong"


def test_live_hibp_sha1_and_padding() -> None:
    pwned = check_password_pwned("password123", mode="sha1", use_padding=True)
    assert pwned.is_pwned is True
    assert pwned.breach_count > 100_000
    assert pwned.prefix_sent == "CBFDAC"[:5]
    assert len(pwned.prefix_sent) == 5
    assert pwned.padded_entries_filtered > 0

    safe = check_password_pwned("X9$vQ2!mK7#pL4@zR8&wN5_UnlikelyBreach2026!", mode="sha1", use_padding=True)
    assert safe.is_pwned is False
    assert safe.breach_count == 0


def test_live_hibp_ntlm_mode() -> None:
    pwned_ntlm = check_password_pwned("Password", mode="ntlm", use_padding=True)
    assert pwned_ntlm.is_pwned is True
    assert pwned_ntlm.breach_count > 10_000
    assert pwned_ntlm.hash_mode == "NTLM"
