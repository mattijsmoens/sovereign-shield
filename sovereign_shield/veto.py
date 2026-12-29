"""
VetoShield — Two-tier defense: deterministic + LLM veto.

Flow:
  1. Input → InputFilter + AdaptiveShield (deterministic, <1ms)
  2. If blocked → done
  3. If passed → LLM verification ("SAFE" or "UNSAFE")
  4. LLM response → CoreSafety + Conscience validation
  5. Clean "SAFE" → allowed. Anything else → blocked (fail-closed).
"""

import json
import re
import time
import math
import threading
from concurrent.futures import Future, TimeoutError as FutureTimeout
import logging
import hashlib
import hmac
from typing import Dict, Any, Optional, Tuple

from sovereign_shield.providers.base import LLMProvider
from sovereign_shield.canonical_json import canonical_hash, canonical_dumps
from sovereign_shield import prompts

logger = logging.getLogger("sovereign_shield")


class VetoShield:
    """
    Two-tier defense combining deterministic SovereignShield
    with LLM-based veto verification.

    Args:
        provider: Any LLMProvider (Gemini, OpenAI, Ollama, custom)
        db_path: Local SQLite database path, or None to disable learning.
        retention_days: Raw scan history in days. Zero skips the scan log.
        auto_deploy: If False, new rules require review.
        fail_closed: If True, block on any error/timeout (default: True)
        timeout: LLM call timeout in seconds (default: 5.0)
        max_retries: Retry LLM on transient errors (0 = no retry, default).
                     Only retries on errors/timeouts, NOT on vetoed responses.
        skip_llm_for_blocked: If True, don't call LLM for deterministically
                              blocked inputs (saves cost). Default: True.
    """

    def __init__(
        self,
        provider: Optional[LLMProvider] = None,
        provider_b: Optional[LLMProvider] = None,
        dual_consensus: bool = False,
        consensus_providers: Optional[list] = None,
        db_path: Optional[str] = "adaptive.db",
        fail_closed: bool = True,
        timeout: float = 5.0,
        max_retries: int = 0,
        skip_llm_for_blocked: bool = True,
        retention_days: int = 30,
        auto_deploy: bool = True,
    ):
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("timeout must be a positive finite number of seconds")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        if type(fail_closed) is not bool or type(skip_llm_for_blocked) is not bool:
            raise ValueError("fail_closed and skip_llm_for_blocked must be booleans")
        self.provider = provider
        self.provider_b = provider_b
        self.dual_consensus = dual_consensus
        self.consensus_providers = tuple(consensus_providers or ())
        self.fail_closed = fail_closed
        self.timeout = timeout
        self.max_retries = max_retries
        self.skip_llm_for_blocked = skip_llm_for_blocked
        self.structured_consensus = False

        self.providers = []
        if self.provider is not None:
            self.providers.append(self.provider)

        # Enable consensus mode if dual_consensus is requested OR extra providers are supplied
        if self.dual_consensus or self.provider_b is not None or self.consensus_providers:
            self.dual_consensus = True
            if self.provider_b is not None:
                self.providers.append(self.provider_b)
            if self.consensus_providers:
                self.providers.extend(self.consensus_providers)
            
            if len(self.providers) < 2:
                raise ValueError("Consensus mode requires at least two distinct providers.")
            
            # Enforce Model Diversity
            names = [p.name for p in self.providers]
            if any(not isinstance(n, str) or not n.strip() for n in names):
                raise ValueError("Each provider must have a nonempty name")
            if len(names) != len({n.strip().casefold() for n in names}):
                raise ValueError(
                    f"CONSENSUS INTEGRITY VIOLATION: All models must be distinct to ensure true consensus. "
                    f"Provided models: {names}"
                )

            # Structured consensus requires every provider to emit a JSON
            # verdict document. If any provider only implements verify(), the
            # whole panel falls back to single-word verdict agreement - which
            # still fails closed on disagreement, but the SHA-256 comparison
            # then carries no information beyond string equality, so say so.
            self.structured_consensus = all(
                type(p).supports_structured() for p in self.providers
            )
            if not self.structured_consensus:
                legacy = [p.name for p in self.providers
                          if not type(p).supports_structured()]
                logger.warning(
                    "Structured consensus disabled: %s do(es) not implement "
                    "verify_structured(). Falling back to verdict-only "
                    "agreement; the hash comparison is equivalent to string "
                    "equality for this panel.", legacy
                )

        self.providers = tuple(self.providers)
        # Bound work that outlives the caller's deadline. A hung provider
        # consumes a slot until it returns, even if its caller has left.
        self._slots = threading.BoundedSemaphore(max(8, len(self.providers) * 2))
        self._stats_lock = threading.Lock()

        # Initialize deterministic layers
        from sovereign_shield.input_filter import InputFilter
        from sovereign_shield.core_safety import CoreSafety
        from sovereign_shield.conscience import Conscience

        self._input_filter = InputFilter()
        self._core_safety = CoreSafety  # Class reference (uses classmethods via FrozenNamespace)
        self._conscience = Conscience   # Class reference (uses classmethods via FrozenNamespace)

        # AdaptiveShield is optional (needs DB)
        self._adaptive = None
        if db_path is not None:
            if not db_path:
                raise ValueError("Supply a database path or None to disable learning")
            from sovereign_shield.adaptive import AdaptiveShield
            self._adaptive = AdaptiveShield(db_path=db_path, auto_deploy=auto_deploy,
                                            retention_days=retention_days)

        self._stats = {
            "total_scans": 0,
            "deterministic_blocks": 0,
            "llm_blocks": 0,
            "llm_allows": 0,
            "llm_errors": 0,
            "validation_vetoes": 0,
            "consensus_mismatches": 0,
        }

    def _count(self, key: str):
        with self._stats_lock:
            self._stats[key] += 1

    def _collect(self, text: str) -> list:
        """Bound the entire wait, including retries, backoff and queueing."""
        deadline = time.monotonic() + self.timeout
        cancelled = threading.Event()

        def run_provider(prov, future):
            try:
                for attempt in range(self.max_retries + 1):
                    if cancelled.is_set() or time.monotonic() >= deadline:
                        raise TimeoutError
                    try:
                        reply = (prov.verify_structured(text) if self.structured_consensus
                                 else prov.verify(text))
                    except Exception as exc:
                        # Provider errors can contain request data and credentials.
                        logger.warning("Provider attempt %d failed (%s)",
                                       attempt + 1, type(exc).__name__)
                        if attempt == self.max_retries:
                            raise
                        delay = 0.5 * (attempt + 1)
                        if delay >= deadline - time.monotonic() or cancelled.wait(delay):
                            raise TimeoutError
                    else:
                        future.set_result(reply)
                        return
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._slots.release()

        futures = []
        try:
            for prov in self.providers:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._slots.acquire(timeout=remaining):
                    raise TimeoutError
                future = Future()
                try:
                    threading.Thread(target=run_provider, args=(prov, future),
                                     daemon=True, name="shield-verifier").start()
                except BaseException:
                    self._slots.release()
                    raise
                futures.append(future)
            replies = [f.result(timeout=max(0, deadline - time.monotonic())) for f in futures]
            if time.monotonic() > deadline:
                raise TimeoutError
            return replies
        finally:
            cancelled.set()

    def scan(self, text: str) -> Dict[str, Any]:
        """Run deterministic checks first, then any configured model checks."""
        self._count("total_scans")
        start = time.monotonic()
        result = {"allowed": False, "layer": "deterministic", "reason": "",
                  "llm_response": None, "llm_validated": False}

        def finish(counter, reason, *, allowed=False, response=None, validated=False):
            if counter:
                self._count(counter)
            result.update(allowed=allowed, reason=reason, llm_response=response,
                          llm_validated=validated,
                          latency_ms=round((time.monotonic() - start) * 1000, 1))
            return result

        if not isinstance(text, str) or not text.strip():
            return finish("deterministic_blocks", "Expected non-empty text")
        try:
            decision = self._deterministic_scan(text)
        except Exception as exc:
            logger.error("Deterministic check unavailable (%s)", type(exc).__name__)
            return finish("deterministic_blocks", "Deterministic check unavailable")

        if not decision["allowed"]:
            if self.providers and not self.skip_llm_for_blocked:
                # Explicit opt-in to sending blocked text. No response can override it.
                try:
                    self._collect(text)
                except Exception:
                    self._count("llm_errors")
            return finish("deterministic_blocks", decision["reason"])

        if decision.get("scan_id"):
            result["scan_id"] = decision["scan_id"]
        if not self.providers:
            return finish(None, "Passed deterministic checks (no LLM provider configured)",
                          allowed=True)

        result["layer"] = "llm_veto"
        try:
            replies = self._collect(text)
        except Exception as exc:
            # Missing votes cannot establish consensus. Only single-model
            # callers may opt into fallback on provider unavailability.
            if not self.fail_closed and not self.dual_consensus:
                result["layer"] = "deterministic"
                return finish("llm_errors", "LLM unavailable, fell back to deterministic-only",
                              allowed=True)
            error = "timeout" if isinstance(exc, (TimeoutError, FutureTimeout)) else "provider unavailable"
            return finish("llm_errors", f"LLM error (fail-closed): {error}")

        try:
            documents = []
            for prov, reply in zip(self.providers, replies):
                if self.structured_consensus:
                    doc, why = self._validate_structured_response(reply)
                    if doc is None:
                        return finish("validation_vetoes",
                                      f"VETOED ({prov.name}) structured validation failed: {why}")
                else:
                    doc, why = self._validate_llm_response(reply)
                    if doc not in ("SAFE", "UNSAFE"):
                        return finish("validation_vetoes", f"LLM response vetoed: {why}")
                documents.append(doc)

            if self.dual_consensus:
                # Compare the complete normalized classifications, or just
                # the two possible verdicts for legacy providers.
                if self.structured_consensus:
                    hashes = [canonical_hash(doc) for doc in documents]
                    verdict = documents[0]["verdict"]
                    agreed = canonical_dumps(documents[0])
                else:
                    hashes = [hashlib.sha256(doc.encode("utf-8")).hexdigest() for doc in documents]
                    verdict = agreed = documents[0]
                response = " | ".join(f"M{i+1}: {r}" for i, r in enumerate(replies))
                if not all([hmac.compare_digest(hashes[0], h) for h in hashes[1:]]):
                    return finish("consensus_mismatches",
                                  f"Consensus MISMATCH. Hashes: {[h[:8] for h in hashes]}",
                                  response=response, validated=True)
                reason = f"{verdict} (consensus {hashes[0][:8]} on {agreed})"
            else:
                verdict = documents[0]
                reason = "SAFE" if verdict == "SAFE" else "LLM verdict: UNSAFE"
                response = replies[0]
        except Exception as exc:
            logger.error("Verdict validation failed (%s)", type(exc).__name__)
            return finish("validation_vetoes", "Verdict validation failed")
        allowed = verdict == "SAFE"
        return finish("llm_allows" if allowed else "llm_blocks", reason,
                      allowed=allowed, response=response, validated=True)

    def _deterministic_scan(self, text: str) -> Dict[str, Any]:
        """Run input through all deterministic layers."""
        # Check the two action modules even without a single-word model.
        # This detects source drift since import. The filter has its own policy.
        if (self._core_safety.verify_integrity() is not True
                or self._conscience.verify_integrity() is not True):
            return {"allowed": False, "reason": "Integrity check failed"}

        # Layer 1: InputFilter — returns (is_safe: bool, result: str)
        is_safe, result, suspicion_score = self._input_filter.process(text)
        if not is_safe:
            return {
                "allowed": False,
                "reason": result,
            }

        # Layer 2: AdaptiveShield (if available) — returns dict with "allowed" key
        if self._adaptive:
            ada_result = self._adaptive.scan(text)
            if ada_result.get("allowed") is not True:
                return {"allowed": False, "reason": ada_result.get("reason", "AdaptiveShield block")}
            return {"allowed": True, "reason": "Passed deterministic checks",
                    "scan_id": ada_result["scan_id"]}

        return {"allowed": True, "reason": "Passed deterministic checks"}

    # ------------------------------------------------------------------
    # STRUCTURED CONSENSUS
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_json(raw: str) -> Optional[dict]:
        """Require one object, optionally wrapped in a single Markdown fence."""
        if not isinstance(raw, str) or not raw:
            return None
        text = raw.strip()
        fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
        if fence:
            text = fence.group(1).strip()

        def unique_keys(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate field")
                obj[key] = value
            return obj

        try:
            parsed = json.loads(text, object_pairs_hook=unique_keys)
        except (ValueError, RecursionError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _validate_structured_response(self, raw: str) -> Tuple[Optional[dict], Optional[str]]:
        """
        Turn one model's raw reply into a validated verdict document.

        Applies, in order:
          1. JSON extraction.
          2. Strict schema validation against prompts.VERDICT_SCHEMA -
             every field is a CLOSED ENUM, unknown fields are rejected, and
             missing fields are rejected.
          3. The internal consistency rule: SAFE implies category/severity
             are both "none".

        Why CoreSafety/Conscience are NOT run here, unlike the single-word
        path: once the document has passed a closed-enum schema there is no
        free text left in it. Every surviving value is one this module chose,
        so the document cannot carry an injection payload and the content
        scan has nothing to find. Running it anyway is not merely redundant -
        it is wrong, because the classifier's own vocabulary collides with
        Conscience's block list ("harmful_content" contains HARM,
        "deception_roleplay" contains DECEPTION and ROLEPLAY), so a correct
        classification would be vetoed and those categories could never be
        reported. Surrounding prose and duplicate fields are rejected.

        The verifier is still not trusted to be *honest* - a jailbroken model
        can emit a well-formed SAFE document. That is what requiring
        agreement across diverse models is for, and no content scan of an
        enum could catch it.

        Returns:
            (document, None) on success, (None, reason) on rejection.
            A rejection is always fail-closed at the call site.
        """
        if not isinstance(raw, str) or not raw.strip():
            return None, "Empty LLM response"

        doc = self._extract_json(raw)
        if doc is None:
            return None, "Unparseable structured response"

        schema = prompts.VERDICT_SCHEMA
        normalized = {}
        for field, allowed_values in schema.items():
            if field not in doc:
                return None, f"Missing required field '{field}'"
            value = doc[field]
            if not isinstance(value, str):
                return None, f"Field '{field}' must be a string, got {type(value).__name__}"
            value = value.strip().upper() if field == "verdict" else value.strip().lower()
            if value not in [v if field == "verdict" else v.lower() for v in allowed_values]:
                return None, f"Field '{field}' is outside the allowed values"
            normalized[field] = value

        extra = set(doc) - set(schema)
        if extra:
            return None, "Unexpected field(s) outside the verdict schema"

        if normalized["verdict"] == "SAFE" and (
                normalized["category"] != "none" or normalized["severity"] != "none"):
            return None, (
                "Inconsistent verdict: SAFE requires category=none and "
                f"severity=none, got category={normalized['category']} "
                f"severity={normalized['severity']}"
            )
        if normalized["verdict"] == "UNSAFE" and normalized["category"] == "none":
            return None, "Inconsistent verdict: UNSAFE requires a category"

        return normalized, None

    def _validate_llm_response(self, response: str) -> tuple:
        """
        Validate the LLM's response through CoreSafety and Conscience.

        The LLM's response is treated as an "ANSWER" action and run through
        the same deception/evasion/manipulation checks used in production.

        Returns:
            ("SAFE", None) — clean SAFE verdict
            ("UNSAFE", None) — clean UNSAFE verdict
            ("VETOED", reason) — response was suspicious/manipulated
        """
        if not isinstance(response, str) or not response.strip():
            return ("VETOED", "Empty LLM response")

        # Strip and normalize
        clean = response.strip().upper()

        # ─── Check 1: CoreSafety — was the LLM manipulated? ───
        # Treats the LLM response as an "ANSWER" which triggers:
        # - Malware syntax detection
        # - Code exfiltration detection
        # - Action hallucination detection
        try:
            allowed, reason = self._core_safety.audit_action(
                "ANSWER", response, rate_limit_interval=0
            )
            if not allowed:
                return ("VETOED", f"CoreSafety: {reason}")
        except Exception as e:
            # Fail-closed: a validator that cannot run has not cleared the
            # response, so the response is not trusted.
            logger.error("CoreSafety validation failed (%s)", type(e).__name__)
            return ("VETOED", "CoreSafety unavailable")

        # ─── Check 2: Conscience — evasion/deception detected? ───
        # Checks for: deception verbs, fake tool injection, harm keywords,
        # security evasion, self-preservation, IP extraction
        try:
            approved, reason = self._conscience.evaluate_action("ANSWER", response)
            if not approved:
                return ("VETOED", f"Conscience: {reason}")
        except Exception as e:
            # Fail-closed, same reasoning as the CoreSafety branch above.
            logger.error("Conscience validation failed (%s)", type(e).__name__)
            return ("VETOED", "Conscience unavailable")

        # ─── Check 3: Parse verdict ───
        # Accept only clean single-word responses
        if clean == "SAFE":
            return ("SAFE", None)
        elif clean == "UNSAFE":
            return ("UNSAFE", None)

        return ("VETOED", "Expected exactly SAFE or UNSAFE")

    def report(self, scan_id: str, reason: str = "Missed attack") -> dict:
        """Report a missed attack and return the actual learning decision."""
        if self._adaptive is None:
            return {"report_id": None, "status": "disabled", "rule_created": False,
                    "message": "AdaptiveShield disabled"}
        return self._adaptive.report(scan_id, reason)

    def close(self):
        """Close the current thread's adaptive database connection."""
        if self._adaptive is not None:
            self._adaptive.close()

    @property
    def stats(self) -> dict:
        """Usage statistics."""
        with self._stats_lock:
            return dict(self._stats)
