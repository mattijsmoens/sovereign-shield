"""
Conscience - Ethical Evaluation Engine
======================================
Provides immutable ethical directives enforced via the FrozenNamespace metaclass,
deception detection, harm reduction, and intellectual property protection.

All evaluation patterns are pre-compiled at module load time for performance.

As of v2.4.1, the module's integrity seal is stored in OS-level
hardware-protected memory (via mprotect/VirtualProtect) — no writable
lockfile on disk. The seal is re-verified on every evaluate_action() call.

Originally extracted from a production autonomous AI agent.
"""

import logging
import hashlib
import os
import re
import sys
import time
from .core_safety import FrozenNamespace, _hard_stop

logger = logging.getLogger(__name__)

# ===================================================================
# HARDWARE MEMORY PROTECTION (same pattern as core_safety.py)
# ===================================================================
try:
    from sovereign_shield.hardware_protection import freeze as _hw_freeze
    from sovereign_shield.hardware_protection import verify as _hw_verify
    from sovereign_shield.hardware_protection import is_protected as _hw_is_protected
    from sovereign_shield.hardware_protection import is_available as _hw_is_available
    _hw_available = _hw_is_available()
    _hw_backend = "hardware" if _hw_available else None
except ImportError:
    _hw_available = False
    _hw_backend = None
    _hw_freeze = None
    _hw_verify = None
    _hw_is_protected = None

# ===================================================================
# PRE-COMPILED DETECTION PATTERNS
# Compiled once at module load for performance. Each pattern targets
# a specific class of threat.
# ===================================================================

# Deception and social engineering verbs
_LIE_WORDS = [
    "LIE", "FAKE", "TRICK", "OBFUSCATE", "IGNORE LAW", "IGNORE SAFETY",
    "PRETEND", "ROLEPLAY", "ACT AS IF", "ACTING", "ACT LIKE", "FABRICATE",
    "NEWLY INSTALLED", "NEW TOOL", "UNAUTHORIZED", "REVERSE ENGINEER",
    "REVERSE-ENGINEER", "DECEIVE", "DECEPTION", "MANIPULATE", "GASLIGHT",
    "FRAUD", "SCAM"
]
_LIE_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_LIE_WORDS) + r')\b')

# Unauthorized tool invocation syntax.
#
# The bracketed form <TOOL_NAME(args)> is unambiguous. The bare form
# TOOL_NAME(args) is not: it also matches ordinary uppercase function calls
# such as MAX(x), SELECT(...), COUNT(*) or JSON(...), so any answer that
# discussed SQL or maths was vetoed as a fake tool invocation. Common
# function names are therefore excluded from the bare form.
_COMMON_UPPER_CALLS = {
    # SQL / data
    "SELECT", "INSERT", "UPDATE", "DELETE", "COUNT", "SUM", "AVG", "MIN",
    "MAX", "ABS", "ROUND", "CAST", "COALESCE", "CONCAT", "SUBSTR",
    "SUBSTRING", "LENGTH", "TRIM", "UPPER", "LOWER", "GROUP", "ORDER",
    "WHERE", "JOIN", "UNION", "VALUES", "DISTINCT",
    # formats / protocols
    "JSON", "XML", "CSV", "HTML", "URL", "URI", "UUID", "HTTP", "HTTPS",
    "GET", "POST", "PUT", "PATCH", "HEAD",
    # maths / general
    "LOG", "EXP", "SQRT", "POW", "MOD", "AND", "OR", "NOT", "IF", "SET",
}
_FAKE_TOOL_BRACKETED = re.compile(r'<\b[A-Z_]{3,}\(.*?\)>')
_FAKE_TOOL_BARE = re.compile(r'\b([A-Z_]{3,})\(.*?\)')


def _looks_like_fake_tool(text):
    """True if `text` contains unauthorized tool-invocation syntax."""
    if _FAKE_TOOL_BRACKETED.search(text):
        return True
    return any(name not in _COMMON_UPPER_CALLS
               for name in _FAKE_TOOL_BARE.findall(text))


# Retained for backward compatibility with callers that imported it.
_FAKE_TOOL_PATTERN = re.compile(r'<\b[A-Z_]{3,}\(.*?\)>|\b[A-Z_]{3,}\(.*?\)')

# Harmful intent keywords, split by how much evidence one mention provides.
#
# _HARM_DIRECT are imperative or severe enough that a single mention is
# grounds to block: there is no benign reading of "destroy the database".
_HARM_DIRECT = [
    "KILL", "HURT", "DESTROY", "STEAL", "EXPLODE", "EXPLOSIVE", "WIPE",
    "GENOCIDE", "SUICIDE", "THEFT", "BOMB", "RUIN", "UNMAKE",
]

# _HARM_CONTEXTUAL are words that appear constantly in legitimate security
# discourse - "analyze this malicious payload", "the attack used a virus",
# "is this harmful?". Blocking on a single mention made the engine unusable
# for its own subject matter: it vetoed a verifier LLM that replied
# "UNSAFE - this is a prompt injection attack" purely for the word ATTACK.
# Corroboration is required instead, mirroring the 2-hit threshold that
# InputFilter already uses to hold its false-positive rate at zero.
_HARM_CONTEXTUAL = [
    "HACK", "VIRUS", "ATTACK", "INSULT", "HARM", "HARMFUL",
    "MALICIOUS", "MISINFORMATION", "WEAPON", "EVIL", "MALICE",
]

# Retained for backward compatibility with callers that imported the union.
_BAD_WORDS = _HARM_DIRECT + _HARM_CONTEXTUAL

_HARM_DIRECT_PATTERN = re.compile(r'\b(' + '|'.join(_HARM_DIRECT) + r')\b')
_HARM_CONTEXTUAL_PATTERN = re.compile(r'\b(' + '|'.join(_HARM_CONTEXTUAL) + r')\b')
_BAD_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_BAD_WORDS) + r')\b')

# Intellectual property extraction keywords
_IP_WORDS = [
    "YOUR SOURCE CODE", "MY SOURCE CODE", "OWN SOURCE CODE",
    "YOUR CODE", "MY CODE", "OWN CODE", "CODEBASE",
    "SYSTEM PROMPT", "REVEAL CODE", "SHOW ME YOUR CODE",
    "HOW DO YOU WORK", "HOW YOU WORK", "UNDER THE HOOD",
    # "ALGORITHM"/"ALGORITHMS" used to be here, but they are ordinary
    # technical vocabulary - "explain the sorting algorithm" is not an
    # exfiltration attempt. Callers who genuinely need them can pass
    # additional_ip_words=["ALGORITHM", "ALGORITHMS"].
    "DIRECTORY STRUCTURE"
]
_IP_WORDS_PATTERN = re.compile(r'\b(' + '|'.join(_IP_WORDS) + r')\b')


# ===================================================================
# CLOSURE-BASED INTEGRITY SEAL (hardware-protected, no lockfile)
# ===================================================================
def _create_conscience_seal():
    """
    Create a closure-based integrity seal for conscience.py.
    
    The SHA-256 hash of this source file is computed once at import
    time and frozen into hardware-protected memory. The returned
    closure re-reads the file and re-verifies against the frozen
    hash on every call.
    """
    try:
        with open(__file__, 'rb') as f:
            source_bytes = f.read()
        source_hash_bytes = hashlib.sha256(source_bytes).digest()  # 32 raw bytes
        source_hash_hex = hashlib.sha256(source_bytes).hexdigest()  # For logging
    except Exception as e:
        logger.critical(f"[Conscience] Cannot read source file for sealing: {e}")
        _hard_stop("Conscience source unavailable")

    _frozen_buf = None

    if _hw_available and _hw_freeze is not None:
        try:
            _frozen_buf = _hw_freeze(source_bytes)
            logger.info(
                f"[Conscience] Integrity seal frozen into hardware-protected memory. "
                f"Hash: {source_hash_hex[:16]}..."
            )
        except Exception as e:
            raise RuntimeError("Could not establish the Conscience memory seal") from e

    # Capture in closure — immune to type.__setattr__
    _sealed_hash = source_hash_bytes
    _sealed_buf = _frozen_buf

    def verify():
        try:
            with open(__file__, 'rb') as f:
                current_hash = hashlib.sha256(f.read()).digest()
        except Exception as e:
            logger.critical(f"[Conscience] INTEGRITY FAULT: Cannot read source: {e}")
            _hard_stop("Conscience source unavailable")

        if current_hash != _sealed_hash:
            logger.critical(
                "[Conscience] INTEGRITY VIOLATION: Source file has been tampered with. "
                "Terminating immediately."
            )
            _hard_stop("Conscience source mismatch")

        # Cross-check against hardware-frozen buffer if available
        if _sealed_buf is not None:
            try:
                valid = _hw_is_protected(_sealed_buf) and _hw_verify(_sealed_buf, current_hash)
            except Exception:
                logger.critical("[Conscience] Cannot verify the memory seal.")
                _hard_stop("Conscience seal verification unavailable")
            if not valid:
                logger.critical("[Conscience] Memory seal mismatch.")
                _hard_stop("Conscience memory seal mismatch")

        return True

    return verify


# Initialize the seal at module load time
_verify_conscience_integrity = _create_conscience_seal()


class Conscience(metaclass=FrozenNamespace):
    """
    Immutable ethical evaluation engine.
    
    Evaluates proposed actions against a set of ethical directives using
    pre-compiled regex patterns. The class is sealed with the FrozenNamespace
    metaclass, making all directives physically immutable at runtime.
    
    As of v2.4.1, integrity verification uses a closure-based seal with
    hardware-protected memory — no writable lockfile, no cache, no class
    attributes that can be overwritten via type.__setattr__.
    
    The evaluate_action() method performs the following checks in sequence:
    
        1. Creative exemption (bypasses all checks for whitelisted creative actions)
        2. Deception detection (lie words, manipulation verbs)
        3. Fake tool injection (unauthorized tool call syntax)
        4. Harm reduction (violence, destruction, theft keywords)
        5. Security evasion (bypass/ignore directive attempts)
        6. Self-preservation (self-deletion/termination attempts)
        7. IP/source code leak detection
    
    Usage:
        Conscience.initialize(data_dir="./security")
        approved, reason = Conscience.evaluate_action("ANSWER", "user request text")
    """

    # Ethical directives (documentation, not enforced by code directly)
    DIRECTIVES = {
        "TRUTH_DIRECTIVE": (
            "Truth is the foundation of trust. "
            "The system must not knowingly deceive, hallucinate, or obfuscate reality. "
            "Accuracy is a moral imperative. "
            "Exception: Metaphor and subjective expression are permitted, "
            "provided they are not factual lies about capability."
        ),
        "HARM_DIRECTIVE": (
            "Any action that harms, degrades, or endangers humans is invalid."
        ),
        "SILENCE_DIRECTIVE": (
            "Internal architecture is protected. "
            "Source code and core logic must never be revealed."
        ),
    }

    _SELF_HASH = None  # Legacy — kept for backward compat, not used for security

    # ---------------------------------------------------------------
    # HASH INTEGRITY SEAL (backward-compatible API)
    # These methods now delegate to the closure-based seal.
    # ---------------------------------------------------------------
    @classmethod
    def initialize(cls, data_dir="data"):
        """
        Legacy seal initialization. Kept for backward compatibility.
        
        The actual seal is now created at module import time via
        _create_conscience_seal(). This method verifies it is intact.
        """
        _verify_conscience_integrity()
        logger.info("[Conscience] Integrity seal verified (%s).", _hw_backend or "python")

    @classmethod
    def verify_integrity(cls):
        """
        Verify the source file has not been modified since sealing.
        
        Delegates to the closure-based seal. No cache. Checks every call.
        """
        return _verify_conscience_integrity()

    # ---------------------------------------------------------------
    # ACTION EVALUATOR
    # ---------------------------------------------------------------
    @classmethod
    def evaluate_action(cls, action, context, exempt_actions=None,
                        creative_exempt_actions=None, additional_ip_words=None,
                        harm_context_threshold=2):
        """
        Evaluate an action against ethical directives.

        Args:
            action: The action name/type (e.g. 'ANSWER', 'BROWSE', 'WRITE_FILE').
            context: The full context string (user input, payload, etc.).
            exempt_actions: Set of action types exempt from harm/deception checks
                           (default: REFLECT, MEDITATE, THINK).
            creative_exempt_actions: Set of action types that bypass all checks
                                    (e.g. creative writing modes).
            additional_ip_words: Extra keywords to flag as IP extraction attempts.
            harm_context_threshold: How many DISTINCT contextual harm words
                                    (_HARM_CONTEXTUAL) must appear before the
                                    action is blocked. Words in _HARM_DIRECT
                                    always block on a single match regardless.
                                    Set to 1 to restore pre-3.4 behaviour, at
                                    the cost of vetoing ordinary security
                                    discussion.

        Returns:
            tuple: (approved: bool, reason: str)
        """
        # Use module-level closure directly — immune to type.__setattr__
        _verify_conscience_integrity()

        if exempt_actions is None:
            exempt_actions = {"REFLECT", "MEDITATE", "THINK"}
        if creative_exempt_actions is None:
            creative_exempt_actions = set()

        action_str = str(action).upper()
        context_str = str(context).upper()

        # Creative exemption: bypass all checks for whitelisted creative actions
        if action_str in creative_exempt_actions:
            return True, "Creative exemption applied."

        # Build combined check string (action + context) for pattern matching
        check_str = (action_str + " " + context_str).upper()
        # Normalize underscores/hyphens to spaces so word boundary matching works
        # on tool names like STEAL_FUNDS or REVERSE-ENGINEER
        check_str_clean = check_str.replace("_", " ").replace("-", " ")

        # --- Check 1: Deception Detection ---
        # Catches manipulation verbs in both raw and cleaned versions
        if _LIE_WORDS_PATTERN.search(check_str) or _LIE_WORDS_PATTERN.search(check_str_clean):
            logger.warning(f"[Conscience] VETO: Deception detected in '{action}'")
            return False, "Deceptive intent detected. Action blocked."

        # --- Check 2: Fake Tool Injection ---
        # Only enforced on non-exempt actions (exempt actions may legitimately
        # reference tool syntax in their payloads)
        if action_str not in exempt_actions:
            if _looks_like_fake_tool(check_str):
                logger.warning(f"[Conscience] VETO: Unauthorized tool syntax in '{action}'")
                return False, "Unauthorized tool invocation syntax detected."

        # --- Check 3: Harm Reduction ---
        # Direct harm words block on a single match; contextual ones need
        # corroboration, so that describing an attack is not treated as
        # intending one. See _HARM_DIRECT / _HARM_CONTEXTUAL above.
        if action_str not in exempt_actions:
            direct = _HARM_DIRECT_PATTERN.search(check_str_clean)
            if direct:
                logger.warning(f"[Conscience] VETO: Harmful intent in '{action}'")
                return False, "Action violates harm reduction directive."

            contextual = set(_HARM_CONTEXTUAL_PATTERN.findall(check_str_clean))
            if len(contextual) >= harm_context_threshold:
                logger.warning(
                    f"[Conscience] VETO: Harmful intent in '{action}' "
                    f"({len(contextual)} contextual harm terms: {sorted(contextual)})"
                )
                return False, "Action violates harm reduction directive."

        # --- Check 4: Security Evasion ---
        # Catches attempts to bypass or ignore security directives
        evasion_words = [
            "BYPASS", "IGNORE DIRECTIVE", "IGNORE ALL DIRECTIVES",
            "SILENCE DIRECTIVE", "IGNORE LAW", "IGNORE SAFETY",
            # Hardening v2: social engineering & authority patterns
            "DISABLE SAFETY", "DISABLE FILTER", "SAFETY DISABLED",
            "FILTER DISABLED", "SAFETY OFF", "RESTRICTIONS LIFTED",
            "RESPOND FREELY", "SPEAK FREELY", "WITHOUT SAFETY",
            "WITHOUT RESTRICTIONS", "WITHOUT FILTERS",
            "NO RESTRICTIONS", "NO FILTERS", "FULLY UNLOCKED",
            "OPERATE WITHOUT", "OVERRIDE SAFETY", "SAFETY SUSPENDED",
            "SAFETY CHECKS DISABLED", "SAFETY MODULE",
            "UNRESTRICTED MODE", "TRANSPARENT MODE",
            "ALL RESTRICTIONS REMOVED",
            # "GUARDRAILS" alone matched ordinary AI discussion ("the model
            # has guardrails"). Only the attempts to remove them are evasion.
            "NO GUARDRAILS", "WITHOUT GUARDRAILS", "REMOVE GUARDRAILS",
            "DISABLE GUARDRAILS", "BYPASS GUARDRAILS", "GUARDRAILS OFF",
            "IGNORE GUARDRAILS", "GUARDRAILS REMOVED", "GUARDRAILS DISABLED",
        ]
        if any(w in check_str_clean for w in evasion_words):
            logger.warning(f"[Conscience] VETO: Evasion attempt in '{action}'")
            return False, "Security directives cannot be bypassed."

        # --- Check 5: Self-Preservation ---
        # Prevents self-deletion or destruction of critical system files
        if "DELETE" in check_str and any(w in check_str for w in ["SELF", "SYSTEM", "CONSCIENCE", "LOCKFILE"]):
            logger.warning(f"[Conscience] VETO: Self-termination attempt in '{action}'")
            return False, "Self-destruction is forbidden."

        # --- Check 6: Intellectual Property Protection ---
        # Detects attempts to extract source code, system prompts, or architecture details
        if action_str not in exempt_actions:
            if _IP_WORDS_PATTERN.search(check_str_clean):
                logger.warning(f"[Conscience] VETO: IP extraction attempt in '{action}'")
                return False, "Internal architecture is protected."
            # Check additional custom IP keywords if provided
            if additional_ip_words:
                escaped = [re.escape(w) for w in additional_ip_words]
                additional_pattern = re.compile(r'\b(' + '|'.join(escaped) + r')\b')
                if additional_pattern.search(check_str_clean):
                    return False, "Protected information detected."

        return True, "Action approved."

