"""Public smoke tests for DTLS 1.3 retry cookies."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from dtlscookie import (
    STAGES,
    build_transcript,
    canonical_hello,
    issue_cookie,
    parse_client_hello,
    parse_cookie,
    process_retry,
    verify_cookie,
    verify_finished,
)

SECRET = "3c" * 32
ADDRESS = "2001:db8::1:443"
OTHER = "2001:db8::2:443"
SESSION = "ab" * 16
KEY = "11" * 32
NEXT_KEY = "22" * 32
ISSUED = 1780272000
SIGALGS = "rsa_pss_rsae_sha256,ecdsa_secp256r1_sha256"
CH1 = (
    "sni=api.example.org;session=%s;alpn=h2;sigalgs=%s;keyshare=x25519:%s"
    % (SESSION, SIGALGS, KEY)
)
POLICY = {
    "sni_suffixes": ("example.org",),
    "allowed_alpn": ("h2",),
    "allowed_groups": ("x25519", "secp256r1"),
    "timeout": 60,
}
HELLO = parse_client_hello(CH1)
COOKIE = issue_cookie(SECRET, ADDRESS, HELLO, ISSUED)
CH2 = CH1.replace("keyshare=x25519:" + KEY, "keyshare=secp256r1:" + NEXT_KEY)
CH2 = CH2 + ";cookie=" + COOKIE
NOW = ISSUED + 30


def framing(*messages: str) -> str:
    buffer = bytearray()
    for message in messages:
        raw = message.encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


HRR = "hrr|" + COOKIE
TRANSCRIPT = framing(HRR, CH1, CH2)
FINISHED = hmac.new(
    bytes.fromhex(SECRET), bytes.fromhex(TRANSCRIPT), hashlib.sha256
).hexdigest()


def test_hello_fields_and_canonical_order() -> None:
    hello = parse_client_hello(CH1)
    assert hello["sni"] == "api.example.org"
    assert hello["session"] == SESSION
    assert hello["sigalgs"] == ("rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256")
    assert hello["group"] == "x25519"
    assert hello["key"] == KEY
    assert hello["cookie"] is None
    assert canonical_hello(hello) == "|".join(
        ("api.example.org", SESSION, "h2", "x25519", KEY, SIGALGS)
    )
    for broken in (
        CH1.replace("session=" + SESSION, "session=" + SESSION.upper()),
        CH1.replace("session=" + SESSION, "session=0x" + SESSION),
        CH1.replace("sigalgs=" + SIGALGS, "sigalgs=rsa_pss_rsae_sha256,rsa_pss_rsae_sha256"),
        CH1.replace("keyshare=x25519:" + KEY, "keyshare=x25519:" + KEY[:62]),
        CH1.replace("keyshare=x25519:", "keyshare=x999:"),
        CH1 + ";sni=other.example.org",
        CH1 + ";realm=example.org",
    ):
        with pytest.raises(ValueError):
            parse_client_hello(broken)


def test_cookie_binds_address_and_age() -> None:
    assert parse_cookie(COOKIE) == {"issued": ISSUED, "mac": COOKIE.split(":")[1]}
    fresh = verify_cookie(COOKIE, HELLO, SECRET, ADDRESS, NOW, 60)
    assert fresh["state"] == "ok"
    assert fresh["age"] == 30
    forged = COOKIE[:-1] + ("0" if COOKIE[-1] != "0" else "1")
    assert verify_cookie(forged, HELLO, SECRET, ADDRESS, NOW, 60)["reason"] == "cookie_forged"
    assert verify_cookie(COOKIE, HELLO, SECRET, OTHER, NOW, 60)["reason"] == "cookie_forged"
    assert verify_cookie(COOKIE, HELLO, SECRET, ADDRESS, ISSUED + 60, 60)["reason"] == (
        "cookie_expired"
    )
    assert verify_cookie(COOKIE, HELLO, SECRET, ADDRESS, ISSUED - 1, 60)["reason"] == (
        "cookie_from_future"
    )


def test_transcript_covers_the_retry_and_both_hellos() -> None:
    assert build_transcript([HRR, CH1, CH2]) == TRANSCRIPT
    assert verify_finished(FINISHED, TRANSCRIPT, SECRET)["state"] == "ok"
    flipped = FINISHED[:-1] + ("0" if FINISHED[-1] != "0" else "1")
    for broken in (
        flipped,
        FINISHED[:-2],
        FINISHED.upper(),
        hmac.new(
            bytes.fromhex(SECRET),
            bytes.fromhex(framing(HRR, CH2, CH1)),
            hashlib.sha256,
        ).hexdigest(),
    ):
        with pytest.raises(ValueError):
            verify_finished(broken, TRANSCRIPT, SECRET)
    assert build_transcript([HRR, CH1, CH2]) != build_transcript([HRR, CH2, CH1])


def test_retry_requires_a_strictly_repeated_hello() -> None:
    carried = CH1 + ";cookie=1:" + "aa" * 16
    first = process_retry(carried, CH2, FINISHED, SECRET, ADDRESS, POLICY, NOW)
    assert first["stage"] == "retry"
    assert first["reason"] == "cookie_not_expected"
    changed = CH2.replace(SESSION, "cd" * 16)
    digest = framing(HRR, CH1, changed)
    signed = hmac.new(bytes.fromhex(SECRET), bytes.fromhex(digest), hashlib.sha256).hexdigest()
    second = process_retry(CH1, changed, signed, SECRET, ADDRESS, POLICY, NOW)
    assert second["stage"] == "retry"
    assert second["reason"] == "hello_changed"
    missing = process_retry(CH1, CH1, FINISHED, SECRET, ADDRESS, POLICY, NOW)
    assert missing["stage"] == "retry"
    assert missing["reason"] == "cookie_missing"


def test_retry_walk_accepts_and_refuses_by_policy() -> None:
    accepted = process_retry(CH1, CH2, FINISHED, SECRET, ADDRESS, POLICY, NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["cookie"] == COOKIE
    assert accepted["alpn"] == "h2"
    assert accepted["group"] == "secp256r1"
    assert accepted["transcript"] == TRANSCRIPT
    assert accepted["next_state"] == {"cookies": {COOKIE: 1}}
    assert process_retry(CH1, CH2, FINISHED, SECRET, ADDRESS, POLICY, NOW) == accepted
    narrow = dict(POLICY, allowed_groups=("x25519",))
    denied = process_retry(CH1, CH2, FINISHED, SECRET, ADDRESS, narrow, NOW)
    assert denied["stage"] == "policy"
    assert denied["reason"] == "group_not_permitted"
    assert denied["stages"] == list(STAGES[:5])
    replayed = process_retry(
        CH1, CH2, FINISHED, SECRET, ADDRESS, POLICY, NOW, {"cookies": {COOKIE: 1}}
    )
    assert replayed["stage"] == "cookie"
    assert replayed["reason"] == "cookie_replayed"