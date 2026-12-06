"""DTLS 1.3 HelloRetryRequest cookie issue and check.

The first ClientHello offers a server name, a session id, a protocol name, the
signature algorithms in the order the client prefers them and a key share.  The
server answers with an HelloRetryRequest whose cookie is a timestamp and a
message authentication code over the address, the canonical first hello and the
timestamp.  The client repeats its hello with the cookie echoed and may change
the key share group and key.  The repeated hello is admitted only when the
cookie is fresh, bound to the peer address, bound to the very same first hello,
unused and covered together with the retry message by the transcript the
finished message signs.  The walk is parse, retry, cookie, transcript, policy
and emit; a refusal stops at its own stage, keeps the stages already walked,
leaves the caller's replay store untouched and publishes nothing.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

ERROR = "invalid retry exchange"
STAGES = ("parse", "retry", "cookie", "transcript", "policy", "emit")
GROUPS = ("x25519", "secp256r1", "x448")
SIGALGS = (
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha256",
    "ed25519",
)
HEX_PATTERN = re.compile(r"[0-9a-f]+")
DIGITS = re.compile(r"[0-9]+")
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
MAX_HELLO = 4096
COOKIE_MAC = 32


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _uint(value, limit):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if number > limit:
        raise ValueError(ERROR)
    return number


def _snapshot(value):
    return copy.deepcopy(value) if isinstance(value, dict) else {}


def parse_client_hello(text):
    """Decode one ClientHello, keeping the signature algorithms in order."""
    body = _text(text, MAX_HELLO)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or not value:
            raise ValueError(ERROR)
        if name not in ("sni", "session", "alpn", "sigalgs", "keyshare", "cookie"):
            raise ValueError(ERROR)
        if name in fields:
            raise ValueError(ERROR)
        fields[name] = value
    for required in ("sni", "session", "alpn", "sigalgs", "keyshare"):
        if required not in fields:
            raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["sni"]):
        raise ValueError(ERROR)
    session = _hex(fields["session"], 64)
    if not 32 <= len(session) <= 64:
        raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["alpn"]):
        raise ValueError(ERROR)
    algorithms = tuple(fields["sigalgs"].split(","))
    if not 1 <= len(algorithms) <= 4:
        raise ValueError(ERROR)
    if len(set(algorithms)) != len(algorithms):
        raise ValueError(ERROR)
    if any(item not in SIGALGS for item in algorithms):
        raise ValueError(ERROR)
    group, sep, key = fields["keyshare"].partition(":")
    if not sep or group not in GROUPS:
        raise ValueError(ERROR)
    key = _hex(key, 128)
    if len(key) != 64:
        raise ValueError(ERROR)
    cookie = fields.get("cookie")
    return {
        "sni": fields["sni"],
        "session": session,
        "alpn": fields["alpn"],
        "sigalgs": algorithms,
        "group": group,
        "key": key,
        "cookie": cookie,
    }


def canonical_hello(hello):
    """Render the hello fields in their declared order."""
    return "|".join(
        (
            hello["sni"],
            hello["session"],
            hello["alpn"],
            hello["group"],
            hello["key"],
            ",".join(hello["sigalgs"]),
        )
    )


def build_transcript(messages):
    """Hash the handshake transcript with a four byte length per message."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError(ERROR)
    buffer = bytearray()
    for message in messages:
        raw = _text(message, MAX_HELLO).encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def parse_cookie(cookie):
    """Split a cookie into its timestamp and its authentication code."""
    text = _text(cookie, 64)
    issued_text, sep, mac = text.partition(":")
    if not sep:
        raise ValueError(ERROR)
    mac = _hex(mac, 32)
    if len(mac) != COOKIE_MAC:
        raise ValueError(ERROR)
    return {"issued": _uint(issued_text, 4102444800), "mac": mac}


def _cookie_mac(secret, address, hello, issued):
    key = bytes.fromhex(_hex(secret, 128))
    message = build_transcript([address, canonical_hello(hello), "%d" % issued])
    return hmac.new(key, bytes.fromhex(message), hashlib.sha256).hexdigest()[:COOKIE_MAC]


def issue_cookie(secret, address, hello, issued):
    """Mint a cookie bound to the peer address and the first hello."""
    if issued < 0:
        raise ValueError(ERROR)
    return "%d:%s" % (issued, _cookie_mac(secret, address, hello, issued))


def verify_cookie(cookie, hello, secret, address, now, timeout):
    """Check the cookie code, its age and the address it was minted for."""
    result = {"state": "rejected", "reason": "", "issued": 0, "age": 0}
    parsed = parse_cookie(cookie)
    expected = _cookie_mac(secret, address, hello, parsed["issued"])
    if not hmac.compare_digest(parsed["mac"], expected):
        result["reason"] = "cookie_forged"
        return result
    age = now - parsed["issued"]
    if age < 0:
        result["reason"] = "cookie_from_future"
        return result
    if age >= timeout:
        result["reason"] = "cookie_expired"
        return result
    result.update(state="ok", issued=parsed["issued"], age=age)
    return result


def verify_finished(finished, transcript, secret):
    """Check the finished code against the bound transcript."""
    signature = _hex(_text(finished, 128), 128)
    if len(signature) != 64:
        raise ValueError(ERROR)
    key = bytes.fromhex(_hex(secret, 128))
    expected = hmac.new(
        key, bytes.fromhex(_hex(transcript, 128)), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "finished": signature}


def _reject(result, stage, reason):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        cookie="",
        alpn="",
        group="",
        transcript="",
    )
    return result


def process_retry(ch1, ch2, finished, secret, address, policy, now, state=None):
    """Walk parse, retry, cookie, transcript, policy and emit for one retry."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "cookie": "",
        "alpn": "",
        "group": "",
        "transcript": "",
        "next_state": _snapshot(state),
    }
    try:
        first = parse_client_hello(ch1)
        second = parse_client_hello(ch2)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_hello")
    if first["cookie"] is not None:
        return _reject(result, "retry", "cookie_not_expected")
    if second["cookie"] is None:
        return _reject(result, "retry", "cookie_missing")
    for name in ("sni", "session", "alpn", "sigalgs"):
        if first[name] != second[name]:
            return _reject(result, "retry", "hello_changed")
    try:
        verdict = verify_cookie(
            second["cookie"],
            first,
            secret,
            address,
            now,
            int(policy.get("timeout", 60)),
        )
    except (TypeError, ValueError):
        return _reject(result, "cookie", "cookie_malformed")
    if verdict["state"] != "ok":
        return _reject(result, "cookie", verdict["reason"])
    used = state.get("cookies") if isinstance(state, dict) else None
    if isinstance(used, dict) and second["cookie"] in used:
        return _reject(result, "cookie", "cookie_replayed")
    hrr = "hrr|" + second["cookie"]
    try:
        transcript = build_transcript([hrr, ch1, ch2])
        verify_finished(finished, transcript, secret)
    except (TypeError, ValueError):
        return _reject(result, "transcript", "bad_finished")
    suffixes = tuple(policy.get("sni_suffixes") or ())
    if not any(
        first["sni"] == item or first["sni"].endswith("." + item) for item in suffixes
    ):
        return _reject(result, "policy", "sni_not_permitted")
    if first["alpn"] not in tuple(policy.get("allowed_alpn") or ()):
        return _reject(result, "policy", "alpn_not_permitted")
    allowed_groups = tuple(policy.get("allowed_groups") or ())
    if second["group"] not in allowed_groups:
        return _reject(result, "policy", "group_not_permitted")
    advance = _snapshot(state)
    cookies = dict(advance.get("cookies") or {})
    cookies[second["cookie"]] = 1
    advance["cookies"] = cookies
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        cookie=second["cookie"],
        alpn=first["alpn"],
        group=second["group"],
        transcript=transcript,
        next_state=advance,
    )
    return result