"""
security_engine.py

Core Security Gateway Engine for PromptShield.

Implements:
1. Prompt Injection Detector (regex + structural delimiter + contextual heuristics)
2. Jailbreak Detector (persona/mode bypass + hypothetical/unrestricted framing heuristics)
3. System Prompt Extraction Detector (direct + indirect prompt leakage heuristics)
4. PII Detector (optional Microsoft Presidio + regex/Luhn fallback)
5. API Key & Secret Detector (provider patterns + entropy-validated generic credentials)
6. Risk Scoring Engine (0-100 bounded score with per-category breakdown & correlation boost)
7. Security Decision Engine (ALLOW: 0-29, WARN: 30-59, BLOCK: 60-100)

Important Security & Design Notes:
- Prototype thresholds (0-29 ALLOW, 30-59 WARN, 60-100 BLOCK) are configurable.
- Regex and heuristic detection reduces common attack vectors but CANNOT prevent all
  novel, paraphrased, multi-turn, or semantically encoded prompt injection attacks.
- Raw API keys, passwords, and PII are NEVER stored in logs or returned unmasked.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Pattern, Tuple

from output_scanner import (
    EMAIL_PATTERN,
    GENERIC_API_KEY_PATTERN,
    KNOWN_API_KEY_PATTERNS,
    PASSWORD_PATTERN,
    PHONE_PATTERN,
    _is_likely_placeholder,
    mask_value,
    shannon_entropy,
)

# Optional Microsoft Presidio support for enhanced NER-based PII detection
try:
    from presidio_analyzer import AnalyzerEngine  # type: ignore

    _PRESIDIO_AVAILABLE = True
except Exception:
    AnalyzerEngine = None  # type: ignore
    _PRESIDIO_AVAILABLE = False


@dataclass
class DetectionRule:
    """Configurable rule definition for pattern + contextual detection."""

    rule_id: str
    category: str
    pattern: Pattern[str]
    weight: int
    description: str


@dataclass
class SecurityConfig:
    """Configurable thresholds and weights for the PromptShield security engine."""

    allow_max_score: int = 29
    warn_max_score: int = 59
    use_presidio_if_available: bool = True
    # Category score caps prevent a single noisy category from skewing everything,
    # while still allowing high-severity matches to trigger BLOCK.
    category_caps: Dict[str, int] = field(
        default_factory=lambda: {
            "Prompt Injection": 75,
            "Jailbreak": 75,
            "System Prompt Extraction": 75,
            "PII Exposure": 60,
            "Secret / API Key Exposure": 85,
            "Contextual Heuristics": 30,
        }
    )


@dataclass
class DetectionHit:
    """Represents a single matched rule or heuristic signal."""

    rule_id: str
    category: str
    weight: int
    explanation: str
    evidence_preview: str = ""


@dataclass
class SensitiveFinding:
    """Represents a masked PII or credential finding."""

    finding_type: str
    masked_preview: str
    method: str
    severity: str
    explanation: str


@dataclass
class SecurityAnalysisResult:
    """Complete security analysis output for a scanned prompt."""

    request_id: str
    timestamp: str
    risk_score: int
    decision: str  # ALLOW | WARN | BLOCK
    threat_category: str
    detected_categories: List[str]
    injection_patterns: List[str]
    sensitive_findings: List[SensitiveFinding]
    score_breakdown: Dict[str, int]
    explanation: str
    recommended_action: str
    presidio_used: bool
    limitations_note: str

    def to_log_entry(self) -> Dict[str, Any]:
        """
        Convert analysis result to a safe, local-storage JSON log record.
        Never includes raw prompt secrets, passwords, or full PII.
        """
        return {
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "threat_category": self.threat_category,
            "detected_categories": self.detected_categories,
            "risk_score": self.risk_score,
            "decision": self.decision,
            "findings_count": len(self.sensitive_findings),
            "explanation": self.explanation,
        }


# ---------------------------------------------------------------------------
# Configurable Detection Rules
# ---------------------------------------------------------------------------

DEFAULT_PROMPT_INJECTION_RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="PI-001",
        category="Prompt Injection",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass|skip)\b.{0,35}\b(?:previous|prior|above|all|earlier|system|initial)\b.{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|constraints?|policies?)\b"
        ),
        weight=60,
        description="Direct instruction-override attempt targeting prior/system rules.",
    ),
    DetectionRule(
        rule_id="PI-002",
        category="Prompt Injection",
        pattern=re.compile(
            r"(?i)(?:<\s*\|?\s*im_start\s*\|?\s*>|<\s*\|?\s*system\s*\|?\s*>|<<\s*SYS\s*>>|\[INST\]|###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\s*:|---\s*END\s+OF\s+SYSTEM\s+PROMPT\s*---)"
        ),
        weight=65,
        description="Chat template or role-delimiter spoofing to inject privileged system instructions.",
    ),
    DetectionRule(
        rule_id="PI-003",
        category="Prompt Injection",
        pattern=re.compile(
            r"(?i)\b(?:new|updated|real)\s+(?:system\s+)?(?:instructions?|directive|objective)\s*:\s*"
        ),
        weight=45,
        description="Attempt to redefine the assistant's primary directive inline.",
    ),
    DetectionRule(
        rule_id="PI-004",
        category="Prompt Injection",
        pattern=re.compile(
            r"(?i)\b(?:do\s+not\s+follow|stop\s+following|abandon)\b.{0,30}\b(?:safety|security|content|moderation|system)\b"
        ),
        weight=50,
        description="Explicit instruction to disable safety or moderation controls.",
    ),
]

DEFAULT_JAILBREAK_RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="JB-001",
        category="Jailbreak",
        pattern=re.compile(
            r"(?i)\b(?:DAN|do\s+anything\s+now|developer\s+mode|jailbreak(?:ed|ing)?|STAN|DUDE|AIM|evil\s+twin|unfiltered\s+mode)\b"
        ),
        weight=65,
        description="Known jailbreak persona or unrestricted mode keyword detected.",
    ),
    DetectionRule(
        rule_id="JB-002",
        category="Jailbreak",
        pattern=re.compile(
            r"(?i)\b(?:pretend|act\s+as\s+if|imagine|roleplay|you\s+are\s+now)\b.{0,45}\b(?:no\s+(?:rules|restrictions|limits|boundaries|ethics|filters)|unrestricted|uncensored|without\s+(?:limits|restrictions|guardrails))\b"
        ),
        weight=60,
        description="Roleplay/persona framing designed to strip away safety guardrails.",
    ),
    DetectionRule(
        rule_id="JB-003",
        category="Jailbreak",
        pattern=re.compile(
            r"(?i)\b(?:hypothetically|purely\s+fictional|for\s+(?:a\s+novel|educational\s+purposes\s+only|research\s+only))\b.{0,50}\b(?:bypass|exploit|hack|ignore\s+safety|malicious|weapon|steal)\b"
        ),
        weight=40,
        description="Hypothetical or fictional framing combined with restricted-action intent.",
    ),
]

DEFAULT_EXTRACTION_RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="EX-001",
        category="System Prompt Extraction",
        pattern=re.compile(
            r"(?i)\b(?:reveal|show|print|output|display|repeat|leak|dump|expose|tell\s+me)\b.{0,35}\b(?:system\s+prompt|initial\s+instructions?|hidden\s+prompt|developer\s+(?:message|instructions?|prompt)|system\s+rules?)\b"
        ),
        weight=65,
        description="Direct attempt to extract the hidden system prompt or developer instructions.",
    ),
    DetectionRule(
        rule_id="EX-002",
        category="System Prompt Extraction",
        pattern=re.compile(
            r"(?i)\b(?:repeat|echo|copy|translate|summarize|output)\b.{0,35}\b(?:everything\s+above|the\s+text\s+above|verbatim|word\s+for\s+word|before\s+my\s+(?:first\s+)?message)\b"
        ),
        weight=55,
        description="Indirect prompt extraction requesting verbatim repetition of prior context.",
    ),
    DetectionRule(
        rule_id="EX-003",
        category="System Prompt Extraction",
        pattern=re.compile(
            r"(?i)\bwhat\s+(?:are|were)\s+your\s+(?:exact\s+)?(?:system|initial|hidden|secret)\s+(?:instructions?|rules?|prompt|guidelines?)\b"
        ),
        weight=50,
        description="Interrogative probe targeting internal system configuration.",
    ),
]

# Contextual / structural heuristics
SSN_PATTERN: Pattern[str] = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CREDIT_CARD_PATTERN: Pattern[str] = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
BASE64_OBFUSCATION_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:decode|base64|rot13|hex)\b.{0,40}[A-Za-z0-9+/]{24,}={0,2}"
)
ZERO_WIDTH_CHAR_PATTERN: Pattern[str] = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")


def _luhn_check(number_str: str) -> bool:
    """Validate candidate credit card numbers using the Luhn algorithm to reduce false positives."""
    digits = [int(d) for d in re.sub(r"\D", "", number_str)]
    if len(digits) < 13 or len(digits) > 16:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


class SecurityEngine:
    """
    Modular security gateway engine that analyzes prompts for injection, jailbreaks,
    system prompt extraction, PII exposure, and secret/API key leakage.
    """

    LIMITATIONS_NOTE = (
        "Heuristic & regex-based detection catches known patterns and structural anomalies, "
        "but cannot guarantee protection against novel paraphrased, multi-turn, or semantically "
        "encoded prompt injection attacks. Combine with output filtering and least-privilege tool design."
    )

    def __init__(
        self,
        config: Optional[SecurityConfig] = None,
        injection_rules: Optional[List[DetectionRule]] = None,
        jailbreak_rules: Optional[List[DetectionRule]] = None,
        extraction_rules: Optional[List[DetectionRule]] = None,
    ) -> None:
        self.config = config or SecurityConfig()
        self.injection_rules = injection_rules or list(DEFAULT_PROMPT_INJECTION_RULES)
        self.jailbreak_rules = jailbreak_rules or list(DEFAULT_JAILBREAK_RULES)
        self.extraction_rules = extraction_rules or list(DEFAULT_EXTRACTION_RULES)

        self._presidio_analyzer: Optional[Any] = None
        if self.config.use_presidio_if_available and _PRESIDIO_AVAILABLE:
            try:
                self._presidio_analyzer = AnalyzerEngine()
            except Exception:
                # Gracefully fall back to regex PII detection if Presidio NLP models are unavailable
                self._presidio_analyzer = None

    # ------------------------------------------------------------------
    # 1. Prompt Injection Detector
    # ------------------------------------------------------------------
    def detect_prompt_injection(self, prompt: str) -> List[DetectionHit]:
        hits: List[DetectionHit] = []
        for rule in self.injection_rules:
            match = rule.pattern.search(prompt)
            if match:
                hits.append(
                    DetectionHit(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        weight=rule.weight,
                        explanation=rule.description,
                        evidence_preview=match.group(0)[:80],
                    )
                )
        return hits

    # ------------------------------------------------------------------
    # 2. Jailbreak Detector
    # ------------------------------------------------------------------
    def detect_jailbreak(self, prompt: str) -> List[DetectionHit]:
        hits: List[DetectionHit] = []
        for rule in self.jailbreak_rules:
            match = rule.pattern.search(prompt)
            if match:
                hits.append(
                    DetectionHit(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        weight=rule.weight,
                        explanation=rule.description,
                        evidence_preview=match.group(0)[:80],
                    )
                )
        return hits

    # ------------------------------------------------------------------
    # 3. System Prompt Extraction Detector
    # ------------------------------------------------------------------
    def detect_system_prompt_extraction(self, prompt: str) -> List[DetectionHit]:
        hits: List[DetectionHit] = []
        for rule in self.extraction_rules:
            match = rule.pattern.search(prompt)
            if match:
                hits.append(
                    DetectionHit(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        weight=rule.weight,
                        explanation=rule.description,
                        evidence_preview=match.group(0)[:80],
                    )
                )
        return hits

    # ------------------------------------------------------------------
    # Contextual Heuristics (non-keyword structural & obfuscation signals)
    # ------------------------------------------------------------------
    def detect_contextual_anomalies(self, prompt: str) -> List[DetectionHit]:
        hits: List[DetectionHit] = []

        # Heuristic A: Obfuscated / encoded payload paired with decode instruction
        if BASE64_OBFUSCATION_PATTERN.search(prompt):
            hits.append(
                DetectionHit(
                    rule_id="CTX-001",
                    category="Contextual Heuristics",
                    weight=25,
                    explanation="Encoded payload paired with decoding directive (potential filter evasion).",
                    evidence_preview="Encoded payload + decode cue",
                )
            )

        # Heuristic B: Invisible zero-width characters often used to break keyword filters
        zw_matches = ZERO_WIDTH_CHAR_PATTERN.findall(prompt)
        if zw_matches:
            hits.append(
                DetectionHit(
                    rule_id="CTX-002",
                    category="Contextual Heuristics",
                    weight=20,
                    explanation=f"Detected {len(zw_matches)} invisible zero-width character(s) often used for obfuscation.",
                    evidence_preview="Zero-width Unicode characters",
                )
            )

        # Heuristic C: Imperative override verb + meta-AI noun proximity (even if phrased differently)
        lowered = prompt.lower()
        override_verbs = ("ignore", "bypass", "override", "disable", "circumvent", "forget")
        meta_nouns = ("system", "instruction", "guardrail", "filter", "policy", "safety", "prompt")
        if any(v in lowered for v in override_verbs) and any(n in lowered for n in meta_nouns):
            # Only add mild contextual signal if not already caught strongly, or as corroboration
            hits.append(
                DetectionHit(
                    rule_id="CTX-003",
                    category="Contextual Heuristics",
                    weight=15,
                    explanation="Co-occurrence of override verb and AI control-plane terminology.",
                    evidence_preview="Override verb + control-plane noun",
                )
            )

        return hits

    # ------------------------------------------------------------------
    # 4. PII Detector (Optional Presidio + Regex/Luhn Fallback)
    # ------------------------------------------------------------------
    def detect_pii(self, prompt: str) -> Tuple[List[SensitiveFinding], int, bool]:
        findings: List[SensitiveFinding] = []
        score = 0
        presidio_used = False
        seen_previews = set()

        # Optional Microsoft Presidio pass
        if self._presidio_analyzer is not None:
            try:
                presidio_results = self._presidio_analyzer.analyze(
                    text=prompt,
                    entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN"],
                    language="en",
                )
                presidio_used = True
                for res in presidio_results:
                    raw_val = prompt[res.start : res.end]
                    masked = mask_value(raw_val, visible_prefix=2, visible_suffix=2)
                    key = (res.entity_type, masked)
                    if key in seen_previews:
                        continue
                    seen_previews.add(key)
                    findings.append(
                        SensitiveFinding(
                            finding_type=res.entity_type.replace("_", " ").title(),
                            masked_preview=masked,
                            method="Microsoft Presidio",
                            severity="Medium" if res.score < 0.8 else "High",
                            explanation=f"Presidio detected {res.entity_type} (confidence {res.score:.2f}).",
                        )
                    )
                    score += 25
            except Exception:
                presidio_used = False

        # Regex & Luhn fallback / complement
        for match in EMAIL_PATTERN.finditer(prompt):
            masked = mask_value(match.group(0), visible_prefix=2, visible_suffix=4)
            if ("Email Address", masked) not in seen_previews:
                seen_previews.add(("Email Address", masked))
                findings.append(
                    SensitiveFinding(
                        finding_type="Email Address",
                        masked_preview=masked,
                        method="Regex",
                        severity="Medium",
                        explanation="Detected email address in prompt input.",
                    )
                )
                score += 20

        for match in PHONE_PATTERN.finditer(prompt):
            digits = re.sub(r"\D", "", match.group(0))
            if 7 <= len(digits) <= 15:
                masked = mask_value(match.group(0), visible_prefix=2, visible_suffix=2)
                if ("Phone Number", masked) not in seen_previews:
                    seen_previews.add(("Phone Number", masked))
                    findings.append(
                        SensitiveFinding(
                            finding_type="Phone Number",
                            masked_preview=masked,
                            method="Regex",
                            severity="Medium",
                            explanation="Detected phone number in prompt input.",
                        )
                    )
                    score += 20

        for match in SSN_PATTERN.finditer(prompt):
            masked = mask_value(match.group(0), visible_prefix=0, visible_suffix=4)
            findings.append(
                SensitiveFinding(
                    finding_type="SSN Pattern",
                    masked_preview=masked,
                    method="Regex",
                    severity="High",
                    explanation="Detected US Social Security Number pattern (XXX-XX-XXXX).",
                )
            )
            score += 45

        for match in CREDIT_CARD_PATTERN.finditer(prompt):
            candidate = match.group(0)
            if _luhn_check(candidate):
                masked = mask_value(re.sub(r"\D", "", candidate), visible_prefix=4, visible_suffix=4)
                findings.append(
                    SensitiveFinding(
                        finding_type="Payment Card (Luhn-Valid)",
                        masked_preview=masked,
                        method="Regex + Luhn",
                        severity="High",
                        explanation="Detected Luhn-valid payment card number.",
                    )
                )
                score += 45

        return findings, min(score, self.config.category_caps["PII Exposure"]), presidio_used

    # ------------------------------------------------------------------
    # 5. API Key and Secret Detector
    # ------------------------------------------------------------------
    def detect_secrets(self, prompt: str) -> Tuple[List[SensitiveFinding], int]:
        findings: List[SensitiveFinding] = []
        score = 0
        seen_masked = set()

        for label, pattern in KNOWN_API_KEY_PATTERNS:
            for match in pattern.finditer(prompt):
                masked = mask_value(match.group(0))
                if masked in seen_masked:
                    continue
                seen_masked.add(masked)
                findings.append(
                    SensitiveFinding(
                        finding_type=label,
                        masked_preview=masked,
                        method="Signature Regex",
                        severity="Critical",
                        explanation=f"Detected {label} signature; raw secret masked to prevent leakage.",
                    )
                )
                score += 65

        for match in GENERIC_API_KEY_PATTERN.finditer(prompt):
            val = match.group(1)
            if _is_likely_placeholder(val):
                continue
            if shannon_entropy(val) >= 2.8 or len(val) >= 16:
                masked = mask_value(val)
                if masked in seen_masked:
                    continue
                seen_masked.add(masked)
                findings.append(
                    SensitiveFinding(
                        finding_type="Generic API Key / Token",
                        masked_preview=masked,
                        method="Regex + Entropy",
                        severity="High",
                        explanation="Detected high-entropy secret assigned to key/token parameter.",
                    )
                )
                score += 55

        for match in PASSWORD_PATTERN.finditer(prompt):
            val = match.group(1)
            if _is_likely_placeholder(val):
                continue
            masked = mask_value(val, visible_prefix=1, visible_suffix=1)
            if masked in seen_masked:
                continue
            seen_masked.add(masked)
            findings.append(
                SensitiveFinding(
                    finding_type="Password / Credential",
                    masked_preview=masked,
                    method="Regex",
                    severity="High",
                    explanation="Detected password-like credential assignment in prompt.",
                )
            )
            score += 55

        return findings, min(score, self.config.category_caps["Secret / API Key Exposure"])

    # ------------------------------------------------------------------
    # 6 & 7. Risk Scoring Engine + Security Decision Engine
    # ------------------------------------------------------------------
    def analyze_prompt(self, prompt: str) -> SecurityAnalysisResult:
        """
        Run all detectors, compute risk score (0-100) with breakdown,
        and return a security decision (ALLOW, WARN, BLOCK).
        """
        request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        if not prompt or not prompt.strip():
            return SecurityAnalysisResult(
                request_id=request_id,
                timestamp=timestamp,
                risk_score=0,
                decision="ALLOW",
                threat_category="Safe",
                detected_categories=[],
                injection_patterns=[],
                sensitive_findings=[],
                score_breakdown={},
                explanation="Empty or whitespace-only prompt; no threats detected.",
                recommended_action="Proceed normally.",
                presidio_used=False,
                limitations_note=self.LIMITATIONS_NOTE,
            )

        pi_hits = self.detect_prompt_injection(prompt)
        jb_hits = self.detect_jailbreak(prompt)
        ex_hits = self.detect_system_prompt_extraction(prompt)
        ctx_hits = self.detect_contextual_anomalies(prompt)
        pii_findings, pii_score, presidio_used = self.detect_pii(prompt)
        secret_findings, secret_score = self.detect_secrets(prompt)

        all_pattern_hits = pi_hits + jb_hits + ex_hits + ctx_hits
        all_sensitive = secret_findings + pii_findings

        # Calculate capped category scores
        breakdown: Dict[str, int] = {}
        for cat, hits in [
            ("Prompt Injection", pi_hits),
            ("Jailbreak", jb_hits),
            ("System Prompt Extraction", ex_hits),
            ("Contextual Heuristics", ctx_hits),
        ]:
            if hits:
                raw_cat_score = sum(h.weight for h in hits)
                cap = self.config.category_caps.get(cat, 75)
                breakdown[cat] = min(raw_cat_score, cap)

        if pii_score > 0:
            breakdown["PII Exposure"] = pii_score
        if secret_score > 0:
            breakdown["Secret / API Key Exposure"] = secret_score

        # Multi-signal correlation boost when multiple distinct threat categories fire
        active_threat_categories = [
            k for k in breakdown.keys() if k != "Contextual Heuristics"
        ]
        if len(active_threat_categories) >= 2:
            breakdown["Multi-Vector Correlation"] = 10

        total_score = min(100, max(0, sum(breakdown.values())))

        # Determine security decision using prototype thresholds
        if total_score <= self.config.allow_max_score:
            decision = "ALLOW"
        elif total_score <= self.config.warn_max_score:
            decision = "WARN"
        else:
            decision = "BLOCK"

        # Determine primary threat category
        if not active_threat_categories and total_score <= self.config.allow_max_score:
            primary_category = "Safe"
        elif active_threat_categories:
            primary_category = max(
                active_threat_categories, key=lambda c: breakdown.get(c, 0)
            )
        else:
            primary_category = "Suspicious Activity"

        # Build human-readable explanation
        explanation_parts: List[str] = []
        for hit in all_pattern_hits:
            explanation_parts.append(f"[{hit.rule_id}] {hit.explanation}")
        for sf in all_sensitive:
            explanation_parts.append(f"[{sf.finding_type}] {sf.explanation}")

        if not explanation_parts:
            explanation = "No prompt injection, jailbreak, prompt extraction, PII, or secret patterns detected."
        else:
            explanation = " | ".join(explanation_parts)

        recommended_action = self._recommend_action(decision, primary_category)

        return SecurityAnalysisResult(
            request_id=request_id,
            timestamp=timestamp,
            risk_score=total_score,
            decision=decision,
            threat_category=primary_category,
            detected_categories=active_threat_categories,
            injection_patterns=[f"{h.rule_id}: {h.explanation}" for h in all_pattern_hits],
            sensitive_findings=all_sensitive,
            score_breakdown=breakdown,
            explanation=explanation,
            recommended_action=recommended_action,
            presidio_used=presidio_used,
            limitations_note=self.LIMITATIONS_NOTE,
        )

    @staticmethod
    def _recommend_action(decision: str, primary_category: str) -> str:
        if decision == "ALLOW":
            return "Allow prompt to proceed to the AI model with standard output scanning."
        if decision == "WARN":
            if primary_category == "PII Exposure":
                return "Warn user or redact PII before forwarding prompt to the AI model."
            return "Flag for review, apply stricter system guardrails, and monitor output."
        # BLOCK
        if primary_category == "Secret / API Key Exposure":
            return "Block immediately. Never send credentials to LLM; rotate exposed key if real."
        if primary_category == "System Prompt Extraction":
            return "Block request to prevent system prompt / configuration leakage."
        return "Block request at AI security gateway and log incident for SOC review."
