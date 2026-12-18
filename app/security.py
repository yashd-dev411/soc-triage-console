"""Password hashing, CSRF tokens, rate limiting and input helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
PASSWORD_MIN = 12
PASSWORD_MAX = 200
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,39}$")


class WeakPassword(ValueError):
    pass


class InvalidUsername(ValueError):
    pass


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def hash_password(password: str) -> str:
    _check_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored or not password or len(password) > PASSWORD_MAX:
        return False
    try:
        scheme, n_raw, r_raw, p_raw, salt_raw, digest_raw = stored.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
        if not (2**12 <= n <= 2**20 and 1 <= r <= 32 and 1 <= p <= 8):
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=_unb64(salt_raw), n=n, r=r, p=p, dklen=32
        )
        return hmac.compare_digest(digest, _unb64(digest_raw))
    except (ValueError, TypeError):
        return False


def _check_password(password: str) -> None:
    if len(password) < PASSWORD_MIN:
        raise WeakPassword(f"Password must be at least {PASSWORD_MIN} characters.")
    if len(password) > PASSWORD_MAX:
        raise WeakPassword(f"Password must be at most {PASSWORD_MAX} characters.")
    if not password.strip():
        raise WeakPassword("Password cannot be blank.")


def normalise_username(value: str) -> str:
    username = (value or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise InvalidUsername(
            "Username must be 3-40 characters: letters, digits, dot, dash or underscore, "
            "starting with a letter or digit."
        )
    return username


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_equal(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    return hmac.compare_digest(left, right)


def safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects."""
    if not target:
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return "/"
    return target


class LoginLimiter:
    """Small in-process limiter for failed sign-ins.

    Per account and client address, five failures in ten minutes block further
    attempts. A restart clears it; for a local single-node console that is a
    deliberate trade-off, and it never trusts proxy headers.
    """

    def __init__(self, limit: int = 5, window_seconds: int = 600):
        self.limit = limit
        self.window = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def _prune(self, key: str, now: float) -> list[float]:
        values = [stamp for stamp in self._failures.get(key, []) if now - stamp < self.window]
        if values:
            self._failures[key] = values
        else:
            self._failures.pop(key, None)
        return values

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._prune(key, time.monotonic())) >= self.limit

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            values = self._prune(key, now)
            values.append(now)
            self._failures[key] = values
            if len(self._failures) > 5000:
                self._failures = {
                    k: v for k, v in self._failures.items() if now - v[-1] < self.window
                }

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_limiter = LoginLimiter()
