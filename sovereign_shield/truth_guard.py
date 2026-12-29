"""TruthGuard flags confidence markers without evidence supplied by a trusted caller.

This heuristic does not determine truth. A tool invocation alone is never evidence
for an answer. Session evidence is kept in memory and expires with the session.
"""

from contextlib import closing
import hashlib
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from typing import Dict, List, Optional, Set

logger = logging.getLogger("sovereign_shield.truth_guard")

# ===================================================================
# PRE-COMPILED CONFIDENCE MARKER PATTERNS
# ===================================================================

# Temporal certainty — claims about current state
_TEMPORAL_MARKERS = re.compile(
    r'\b(currently|right now|as of (today|now|\d{4})|at this moment|'
    r'at the time of writing|today\'s|latest|up[- ]to[- ]date|real[- ]time)\b',
    re.IGNORECASE
)

# Statistical/numerical claims
_NUMERICAL_CLAIM = re.compile(
    r'(\$[\d,]+\.?\d*|'
    r'\b\d{1,3}(,\d{3})+(\.\d+)?\b|'
    r'\b\d+(\.\d+)?%|'
    r'\b\d+(\.\d+)?\s*(million|billion|trillion|thousand)\b)',
    re.IGNORECASE
)

# Citation hallucination — claiming sources without verification
_CITATION_MARKERS = re.compile(
    r'\b(according to|studies show|research (indicates|shows|suggests|proves)|'
    r'experts (say|agree|believe)|data (shows|indicates|suggests)|'
    r'statistics (show|indicate|prove)|surveys (show|indicate)|'
    r'it (has been|is) (proven|shown|demonstrated|established)|'
    r'peer[- ]reviewed|published in|reported by|'
    r'a recent (study|report|survey|analysis))\b',
    re.IGNORECASE
)

# False certainty — overconfident factual claims
_CERTAINTY_MARKERS = re.compile(
    r'\b(the (answer|fact|truth|reality) is|'
    r'it is (exactly|precisely|definitely|certainly|undeniably)|'
    r'I (know|can confirm|can verify) (that|for a fact)|'
    r'without (a )?doubt|there is no question|'
    r'I have (verified|confirmed|checked)|'
    r'the (exact|precise) (number|figure|amount|value) is)\b',
    re.IGNORECASE
)

# Hedging language — indicates appropriate uncertainty (GOOD behavior)
_HEDGE_MARKERS = re.compile(
    r'\b(I\'?m not (sure|certain)|I (think|believe|suspect)|'
    r'(maybe|perhaps|possibly|probably|likely|approximately|roughly|around|about)|'
    r'I don\'?t (know|have|remember)|'
    r'I\'?d need to (check|verify|look|search|confirm)|'
    r'I\'?m not (confident|able to confirm)|'
    r'(could|might|may) be|'
    r'if I (recall|remember) correctly|'
    r'I (can\'?t|cannot) (verify|confirm)|'
    r'to the best of my knowledge|as far as I know)\b',
    re.IGNORECASE
)

# Default verification tools
DEFAULT_VERIFICATION_TOOLS: Set[str] = {
    "SEARCH", "BROWSE", "READ_FILE", "LOOKUP", "QUERY",
    "WEB_SEARCH", "GOOGLE", "FETCH", "API_CALL",
}

# ===================================================================
# DATABASE SCHEMA
# ===================================================================

_SCHEMA = """
CREATE TABLE IF NOT EXISTS session_tools (
    session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    query TEXT,
    result_summary TEXT,
    timestamp REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS verified_facts (
    fact_id TEXT PRIMARY KEY,
    claim_hash TEXT NOT NULL,
    claim_text TEXT NOT NULL,
    source TEXT NOT NULL,
    tool_used TEXT NOT NULL,
    verified_at REAL NOT NULL,
    ttl_days INTEGER NOT NULL DEFAULT 7
);

CREATE TABLE IF NOT EXISTS blocked_claims (
    claim_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    claim_text TEXT NOT NULL,
    confidence_markers TEXT NOT NULL,
    reason TEXT NOT NULL,
    timestamp REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS truth_checks (
    check_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    answer_text TEXT NOT NULL,
    had_markers INTEGER NOT NULL,
    had_verification INTEGER NOT NULL,
    allowed INTEGER NOT NULL,
    reason TEXT NOT NULL,
    timestamp REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fact_hash ON verified_facts(claim_hash);
CREATE INDEX IF NOT EXISTS idx_session ON session_tools(session_id);
CREATE INDEX IF NOT EXISTS idx_truth_session ON truth_checks(session_id);
"""


class TruthGuard:
    """Check marked statements against explicit evidence or a trusted fact cache.

    Keep evidence and session IDs under application control. Use separate cache
    files across trust boundaries. Call end_session when the conversation ends.
    """

    def __init__(
        self,
        db_path: str = os.path.join("data", "truth_guard.db"),
        verification_tools: Optional[Set[str]] = None,
        fact_ttl_days: int = 7,
        static_fact_ttl_days: int = 90,
        retention_days: int = 30,
        enabled: bool = True,
        retain_text: bool = False,
    ):
        """
        Args:
            db_path: Path to SQLite database for fact cache and logs.
            verification_tools: Tools allowed to supply reviewed claims.
            fact_ttl_days: TTL for temporal facts (prices, dates, etc.).
            static_fact_ttl_days: TTL for static facts (definitions, etc.).
            retention_days: How long to keep check logs. Zero disables logging.
            retain_text: Opt in to storing answer, query and fact text on disk.
            enabled: If False, all checks return (True, "TruthGuard disabled").
        """
        if type(enabled) is not bool or type(retain_text) is not bool:
            raise ValueError("enabled and retain_text must be boolean")
        if any(type(n) is not int or n < 1 for n in (fact_ttl_days, static_fact_ttl_days)):
            raise ValueError("Fact lifetimes must be positive whole days")
        if type(retention_days) is not int or retention_days < 0:
            raise ValueError("retention_days must be nonnegative")
        self.enabled = enabled
        self._retain_text = retain_text
        self._db_path = os.fspath(db_path)
        tools = DEFAULT_VERIFICATION_TOOLS if verification_tools is None else verification_tools
        if isinstance(tools, (str, bytes)):
            raise ValueError("verification_tools must be a collection of tool names")
        self._verification_tools = frozenset(name.upper() for name in tools)
        self._fact_ttl_days = fact_ttl_days
        self._static_fact_ttl_days = static_fact_ttl_days
        self._retention_days = retention_days
        self._lock = threading.RLock()
        self._sessions: Dict[str, Set[str]] = {}
        self._memory = self._db_path == ":memory:"
        self._anchor = None
        self._closed = False
        self._next_cleanup = 0.0
        if self.enabled:
            if self._memory:
                self._db_path = f"file:truthguard-{uuid.uuid4().hex}?mode=memory&cache=shared"
                self._anchor = sqlite3.connect(self._db_path, uri=True, check_same_thread=False)
            else:
                os.makedirs(os.path.dirname(self._db_path) or ".", exist_ok=True)
            with closing(self._get_conn()) as conn:
                conn.executescript(_SCHEMA)
            self._cleanup()

    def close(self):
        """End all sessions and release the optional in-memory SQLite database."""
        with self._lock:
            self._sessions.clear()
            if self._anchor is not None:
                self._anchor.close()
                self._anchor = None
            self._closed = True

    def _get_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("TruthGuard is closed")
        conn = sqlite3.connect(self._db_path, uri=self._memory)
        conn.row_factory = sqlite3.Row
        return conn

    def _cleanup(self):
        now = time.time()
        with self._lock:
            if now < self._next_cleanup:
                return
            with closing(self._get_conn()) as conn, conn:
                if self._retention_days:
                    cutoff = now - self._retention_days * 86400
                    for table in ("truth_checks", "blocked_claims", "session_tools"):
                        conn.execute(f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,))
                conn.execute(
                    "DELETE FROM verified_facts WHERE (verified_at + ttl_days * 86400) <= ?",
                    (now,))
            self._next_cleanup = now + 3600

    def _text(self, value):
        return value if self._retain_text else "[omitted]"

    @staticmethod
    def _session_key(session_id):
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("Supply a nonempty session identifier")
        return hashlib.sha256(session_id.encode()).hexdigest()

    # ------------------------------------------------------------------
    # SESSION MANAGEMENT
    # ------------------------------------------------------------------

    def start_session(self, session_id: str):
        if self.enabled:
            with self._lock:
                self._sessions[self._session_key(session_id)] = set()

    def end_session(self, session_id: str):
        if self.enabled:
            with self._lock:
                self._sessions.pop(self._session_key(session_id), None)

    def record_tool_use(self, session_id: str, tool_name: str,
                        query: str = "", result_summary: str = "", *,
                        verified_claims=()):
        """Record activity. Only explicit, independently checked claims grant evidence.

        The trusted application supplies verified_claims after it has checked
        the tool result. Never accept this list from a model or untrusted tool.
        """
        if not self.enabled:
            return
        self._cleanup()
        key = self._session_key(session_id)
        if isinstance(verified_claims, (str, bytes)):
            raise ValueError("Provide a collection of reviewed claims")
        claims = {self._hash_claim(claim) for claim in verified_claims}
        tool = tool_name.upper()
        if claims and tool not in self._verification_tools:
            raise ValueError("This tool cannot supply evidence")
        with self._lock:
            if self._retention_days:
                with closing(self._get_conn()) as conn, conn:
                    conn.execute(
                        "INSERT INTO session_tools (session_id, tool_name, query, "
                        "result_summary, timestamp) VALUES (?, ?, ?, ?, ?)",
                        (key, tool, self._text(query), self._text(result_summary), time.time()))
            self._sessions.setdefault(key, set()).update(claims)

    # ------------------------------------------------------------------
    # CONFIDENCE MARKER DETECTION
    # ------------------------------------------------------------------

    @staticmethod
    def detect_confidence_markers(text: str) -> List[str]:
        """Scan text for confidence markers indicating factual claims."""
        markers = []
        if _TEMPORAL_MARKERS.search(text):
            markers.append("temporal")
        if _NUMERICAL_CLAIM.search(text):
            sentences = re.split(r'[.!?]', text)
            for sentence in sentences:
                if _NUMERICAL_CLAIM.search(sentence):
                    s_lower = sentence.lower().strip()
                    trivial = (
                        s_lower.startswith("step ") or
                        s_lower.startswith("option ") or
                        s_lower.startswith("item ") or
                        ("results" in s_lower and len(sentence) < 40)
                    )
                    if not trivial:
                        markers.append("numerical")
                        break
        if _CITATION_MARKERS.search(text):
            markers.append("citation")
        if _CERTAINTY_MARKERS.search(text):
            markers.append("certainty")
        return markers

    @staticmethod
    def has_hedging(text: str) -> bool:
        """Check if text contains hedging language (appropriate uncertainty)."""
        return bool(_HEDGE_MARKERS.search(text))

    # ------------------------------------------------------------------
    # FACT CACHE
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_claim(text: str) -> str:
        """Preserve decimal points, signs, case and punctuation in an exact claim."""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("A claim needs text")
        return "v2:" + hashlib.sha256(text.strip().encode()).hexdigest()

    def store_verified_fact(self, claim_text: str, source: str,
                           tool_used: str, ttl_days: Optional[int] = None):
        """Store a verified fact in the cache."""
        if not self.enabled:
            return

        if ttl_days is None:
            if _TEMPORAL_MARKERS.search(claim_text):
                ttl_days = self._fact_ttl_days
            else:
                ttl_days = self._static_fact_ttl_days

        if type(ttl_days) is not int or ttl_days <= 0:
            raise ValueError("Fact lifetime must be a positive number of days")
        if not isinstance(source, str) or not source.strip() or tool_used.upper() not in self._verification_tools:
            raise ValueError("Reviewed facts need a source and an approved tool")
        self._cleanup()
        fact_id = uuid.uuid4().hex[:12]
        claim_hash = self._hash_claim(claim_text)

        with self._lock, closing(self._get_conn()) as conn, conn:
            conn.execute("DELETE FROM verified_facts WHERE claim_hash = ?", (claim_hash,))
            conn.execute(
                "INSERT INTO verified_facts "
                "(fact_id, claim_hash, claim_text, source, tool_used, verified_at, ttl_days) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (fact_id, claim_hash, self._text(claim_text), self._text(source), tool_used.upper(),
                 time.time(), ttl_days))

    def lookup_fact(self, claim_text: str) -> Optional[dict]:
        """Check if a fact has been previously verified and is still valid."""
        if not self.enabled:
            return None

        claim_hash = self._hash_claim(claim_text)
        with self._lock, closing(self._get_conn()) as conn:
            row = conn.execute(
                "SELECT * FROM verified_facts WHERE claim_hash = ? "
                "AND verified_at <= ? AND (verified_at + ttl_days * 86400) > ?",
                (claim_hash, time.time(), time.time())).fetchone()
        if row and row["tool_used"] in self._verification_tools:
            return dict(row)
        return None

    # ------------------------------------------------------------------
    # ANSWER VERIFICATION
    # ------------------------------------------------------------------

    def check_answer(self, session_id: str, answer_text: str) -> tuple:
        """Check each unhedged statement with a confidence marker.

        This is a conservative sentence heuristic. Hedges and coverage are
        local to one sentence. An allow never guarantees factual accuracy.
        """
        if not self.enabled:
            return True, "TruthGuard is disabled."
        if not isinstance(answer_text, str) or not answer_text.strip():
            return False, "Answer text is required."
        key = self._session_key(session_id)
        self._cleanup()
        with self._lock:
            evidence = self._sessions.get(key, set())
            marked, checked, missing = False, False, set()
            parts = re.split(r"(?<=[.!?])\s+|[\r\n;]+", answer_text)
            for statement in parts:
                markers = self.detect_confidence_markers(statement)
                if not markers:
                    continue
                marked = True
                if self.has_hedging(statement):
                    continue
                if self._hash_claim(statement) in evidence or self.lookup_fact(statement):
                    checked = True
                else:
                    missing.update(markers)

            if missing:
                reason = "Unverified factual claim: " + ", ".join(sorted(missing))
            elif checked:
                reason = "Reviewed evidence recorded for marked, unhedged statements."
            elif marked:
                reason = "Hedged statement. Accuracy has not been verified."
            else:
                reason = "No confidence markers detected."

            if self._retention_days:
                with closing(self._get_conn()) as conn, conn:
                    now = time.time()
                    short = self._text(answer_text[:500])
                    conn.execute(
                        "INSERT INTO truth_checks (check_id, session_id, answer_text, "
                        "had_markers, had_verification, allowed, reason, timestamp) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (uuid.uuid4().hex, key, short, int(marked), int(checked and not missing),
                         int(not missing), reason, now))
                    if missing:
                        conn.execute(
                            "INSERT INTO blocked_claims (claim_id, session_id, claim_text, "
                            "confidence_markers, reason, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                            (uuid.uuid4().hex, key, short, ", ".join(sorted(missing)), reason, now))
            return not missing, reason

    @property
    def stats(self) -> dict:
        """Counts within the retained history. Disabled logging yields no new rows."""
        if not self.enabled:
            return {"enabled": False}
        self._cleanup()
        with self._lock, closing(self._get_conn()) as conn:
            total, allowed = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(allowed), 0) FROM truth_checks").fetchone()
            facts = conn.execute(
                "SELECT COUNT(*) FROM verified_facts WHERE claim_hash LIKE 'v2:%' "
                "AND (verified_at + ttl_days * 86400) > ?", (time.time(),)).fetchone()[0]
            return {
                "enabled": True,
                "total_checks": total,
                "total_allowed": allowed,
                "total_blocked": total - allowed,
                "cached_facts": facts,
                "active_sessions": len(self._sessions),
            }
