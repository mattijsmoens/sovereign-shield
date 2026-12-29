"""Identity allowlist and per-user sliding-window limits for a trusted caller."""

from contextlib import closing
import hashlib
import math
import os
import sqlite3
import threading
import time


def _identity(value):
    """Distinguish integer IDs from strings without writing either to the ledger."""
    if type(value) is int:
        key = "integer:" + str(value)
    elif isinstance(value, str) and value.strip():
        key = "string:" + value
    else:
        raise ValueError("An identity must be a nonempty string or integer")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class Firewall:
    """Rate limiter and identity gate.

    Pass IDs obtained from a trusted authentication layer. None disables the
    identity allowlist. An explicit empty collection denies all users.

    Without ledger_path, windows live in this instance and use a monotonic
    clock. A SQLite path shares a transactional window across cooperating
    processes on one host. Use a dedicated file per policy and a trustworthy
    system clock. User ID digests are pseudonymous, not anonymous.
    """

    def __init__(self, allowed_users=None, rate_limit=60, window=60,
                 block_duration=300, ledger_path=None):
        if isinstance(allowed_users, (str, bytes, dict)):
            raise ValueError("allowed_users must be a collection of identities")
        if type(rate_limit) is not int or rate_limit < 1:
            raise ValueError("rate_limit must be a positive integer")
        if (type(window) not in (int, float) or not math.isfinite(window) or window <= 0
                or type(block_duration) not in (int, float)
                or not math.isfinite(block_duration) or block_duration < 0):
            raise ValueError("window must be positive and block_duration nonnegative")
        self.allowed_users = None if allowed_users is None else frozenset(allowed_users)
        if self.allowed_users is not None:
            for uid in self.allowed_users:
                _identity(uid)
        self.rate_limit = rate_limit
        self.window = window
        self.block_duration = block_duration
        self.ledger_path = None if ledger_path is None else os.fspath(ledger_path)
        self._lock = threading.Lock()
        self._requests = {}
        self._blocked = {}
        self._next_cleanup = 0.0
        if self.ledger_path is not None:
            if not isinstance(self.ledger_path, str) or not self.ledger_path.strip():
                raise ValueError("ledger_path must name a SQLite file")
            if self.ledger_path == ":memory:":
                raise ValueError("Omit ledger_path for in-memory limits")
            os.makedirs(os.path.dirname(self.ledger_path) or ".", exist_ok=True)
            with closing(sqlite3.connect(self.ledger_path)) as db:
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS firewall_hits (uid TEXT NOT NULL, at REAL NOT NULL);
                    CREATE INDEX IF NOT EXISTS firewall_user_time ON firewall_hits (uid, at);
                    CREATE INDEX IF NOT EXISTS firewall_time ON firewall_hits (at);
                    CREATE TABLE IF NOT EXISTS firewall_blocks
                        (uid TEXT PRIMARY KEY, expires REAL NOT NULL);
                """)

    def check_identity(self, user_id):
        """Check the allowlist. This does not authenticate the identity."""
        try:
            _identity(user_id)
        except (ValueError, UnicodeError):
            return False, "Invalid identity."
        if self.allowed_users is None:
            return True, "No whitelist configured."
        if user_id in self.allowed_users:
            return True, "Identity on allowlist."
        return False, "Identity absent from allowlist."

    def _memory_limit(self, uid):
        now = time.monotonic()
        cutoff = now - self.window
        if now >= self._next_cleanup:
            self._requests = {key: hits for key, hits in self._requests.items()
                              if hits and hits[-1] > cutoff}
            self._blocked = {key: end for key, end in self._blocked.items() if end > now}
            self._next_cleanup = now + min(60, self.window)
        expires = self._blocked.get(uid, 0)
        if expires > now:
            return False, f"Rate limited. Try again in {math.ceil(expires - now)}s."
        hits = [at for at in self._requests.get(uid, ()) if at > cutoff]
        self._requests[uid] = hits
        if len(hits) >= self.rate_limit:
            self._blocked[uid] = now + self.block_duration
            return False, "Rate limit exceeded."
        hits.append(now)
        return True, "OK"

    def _persistent_limit(self, uid):
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            db.execute("DELETE FROM firewall_hits WHERE at <= ?", (now - self.window,))
            db.execute("DELETE FROM firewall_blocks WHERE expires <= ?", (now,))
            blocked = db.execute(
                "SELECT expires FROM firewall_blocks WHERE uid = ?", (uid,)).fetchone()
            if blocked:
                return False, f"Rate limited. Try again in {math.ceil(blocked[0] - now)}s."
            count = db.execute(
                "SELECT count(*) FROM firewall_hits WHERE uid = ?", (uid,)).fetchone()[0]
            if count >= self.rate_limit:
                db.execute("INSERT INTO firewall_blocks (uid, expires) VALUES (?, ?)",
                           (uid, now + self.block_duration))
                return False, "Rate limit exceeded."
            db.execute("INSERT INTO firewall_hits (uid, at) VALUES (?, ?)", (uid, now))
            return True, "OK"

    def check_rate_limit(self, user_id):
        """Charge one request. A failed ledger operation refuses the request."""
        try:
            uid = _identity(user_id)
            with self._lock:
                if self.ledger_path is None:
                    return self._memory_limit(uid)
                return self._persistent_limit(uid)
        except (ValueError, UnicodeError, OSError, sqlite3.Error):
            return False, "Invalid identity or rate limit state unavailable."

    def gate(self, user_id):
        """Combine identity and rate checks. Denied identities consume no quota."""
        allowed, reason = self.check_identity(user_id)
        return self.check_rate_limit(user_id) if allowed else (False, reason)
