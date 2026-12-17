from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .security import InvalidCanonicalValue, canonical_digest


class PolicyDefinitionError(ValueError):
    """An enterprise policy definition is invalid or cannot be safely applied."""


class DataProtectionError(RuntimeError):
    """A data-protection evaluation failed; callers must fail closed."""


Detector = Literal["email", "phone", "payment_card", "credential", "pan", "iban", "ssn", "cloud_key", "private_key"]
DataAction = Literal["allow", "redact", "block"]
Channel = Literal["input", "output"]

_DETECTOR_CLASSIFICATION = {
    "email": "confidential",
    "phone": "confidential",
    "payment_card": "restricted",
    "credential": "restricted",
    "pan": "restricted",
    "iban": "restricted",
    "ssn": "restricted",
    "cloud_key": "restricted",
    "private_key": "restricted",
}
_ACTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")

_EMAIL = re.compile(
    r"(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9._%+-])",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_CREDENTIAL = re.compile(
    r"(?i)\b(?:password|passwd|secret(?:[_-]?(?:access[_-]?key|key))?|"
    r"(?:aws[_-]?)?secret[_-]?access[_-]?key|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|private[_-]?key|account[_-]?key|"
    r"shared[_-]?access[_-]?signature|authorization)\b\s*[:=]\s*([^\s,;]{8,})"
)
_PAN = re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])", re.IGNORECASE)
_IBAN = re.compile(r"(?<![A-Z0-9])[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Z0-9])", re.IGNORECASE)
_SSN = re.compile(r"(?<![0-9])(?:[0-9]{3})[- ]?(?:[0-9]{2})[- ]?(?:[0-9]{4})(?![0-9])")
_CLOUD_KEY = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
_CREDENTIAL_FORMATS = (
    re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{8,}={0,2}"),
    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
        r"[^/\s:@]+:[^@\s/]+@[^/\s]+"
    ),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
    ),
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{1,65536}?-----END [A-Z ]*PRIVATE KEY-----"
)

_MAX_DEPTH = 16
_MAX_NODES = 10_000
_MAX_STRING_BYTES = 100_000
_MAX_FINDINGS = 500
_CREDENTIAL_FIELD_NAMES = frozenset({
    "password", "passwd", "secret", "clientsecret", "privatekey",
    "apikey", "accesstoken", "refreshtoken", "bearertoken",
    "authorization", "authheader", "credential", "credentials",
    "secretkey", "accesskey", "awssecretaccesskey", "secretaccesskey",
    "databasepassword", "dbpassword", "postgrespassword", "mysqlpassword",
    "githubtoken", "slacktoken", "openaiapikey", "signingkey",
    "encryptionkey", "sharedaccesssignature", "accountkey",
    "oauthaccesstoken", "oauthrefreshtoken", "privatekeypem", "sshprivatekey",
})
_CREDENTIAL_FIELD_SUFFIXES = (
    "password", "passwd", "secret", "secretkey", "accesskey", "token",
    "apikey", "credential", "credentials", "signingkey", "encryptionkey",
    "privatekey",
)


def _is_credential_field(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return (
        normalized in _CREDENTIAL_FIELD_NAMES
        or normalized.endswith(_CREDENTIAL_FIELD_SUFFIXES)
        or normalized.startswith(("privatekey", "sshprivatekey", "credential"))
    )


class DataProtectionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    detector: Detector
    input_action: DataAction
    output_action: DataAction


class EnterprisePolicyDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    allowed_actions: list[str] = Field(min_length=1, max_length=128)
    data_protection: list[DataProtectionRule] = Field(min_length=5, max_length=9)

    @field_validator("allowed_actions")
    @classmethod
    def validate_allowed_actions(cls, values: list[str]) -> list[str]:
        if any(not isinstance(value, str) or not _ACTION_RE.fullmatch(value) for value in values):
            raise ValueError("allowed_actions contains an invalid action identifier")
        if len(values) != len(set(values)):
            raise ValueError("allowed_actions must not contain duplicates")
        return values

    @model_validator(mode="after")
    def require_complete_detector_coverage(self) -> EnterprisePolicyDefinition:
        detectors = [rule.detector for rule in self.data_protection]
        required = {"email", "phone", "payment_card", "credential", "pan"}
        if len(detectors) != len(set(detectors)) or not required.issubset(detectors):
            raise ValueError(
                "data_protection must configure each baseline detector exactly once; "
                "optional detectors may be added once"
            )
        return self

    @model_validator(mode="after")
    def require_restricted_detector_handling(self) -> EnterprisePolicyDefinition:
        unsafe_detectors = sorted(
            rule.detector
            for rule in self.data_protection
            if _DETECTOR_CLASSIFICATION[rule.detector] == "restricted"
            and "allow" in {rule.input_action, rule.output_action}
        )
        if unsafe_detectors:
            raise ValueError(
                "restricted detectors must redact or block on both input and output: "
                + ", ".join(unsafe_detectors)
            )
        return self


@dataclass(frozen=True)
class DataProtectionResult:
    outcome: Literal["allow", "redact", "block"]
    value: Any | None
    findings: tuple[dict[str, Any], ...]
    reason: str
    changed_values: int

    @property
    def blocked(self) -> bool:
        return self.outcome == "block"

    def audit_summary(self, *, channel: Channel) -> dict[str, Any]:
        return {
            "channel": channel,
            "outcome": self.outcome,
            "reason": self.reason,
            "findings": [dict(item) for item in self.findings],
            "changed_values": self.changed_values,
        }


@dataclass(frozen=True)
class _Match:
    start: int
    end: int
    detector: str
    value_start: int
    value_end: int


def validate_policy_definition(value: Any) -> EnterprisePolicyDefinition:
    try:
        if isinstance(value, EnterprisePolicyDefinition):
            definition = value
        else:
            definition = EnterprisePolicyDefinition.model_validate(value)
    except (ValidationError, TypeError, ValueError) as exc:
        raise PolicyDefinitionError("invalid_enterprise_policy_definition") from exc
    return definition


def policy_definition_document(value: Any) -> dict[str, Any]:
    definition = validate_policy_definition(value)
    try:
        return definition.model_dump(mode="json")
    except (TypeError, ValueError) as exc:
        raise PolicyDefinitionError("invalid_enterprise_policy_definition") from exc


def policy_definition_digest(value: Any) -> str:
    return canonical_digest(policy_definition_document(value))


def _luhn_valid(value: str) -> bool:
    digits = [int(character) for character in value if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _iban_valid(value: str) -> bool:
    """Validate an IBAN checksum (ISO 13616 mod-97); do not infer bank ownership."""
    compact = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(compact) <= 34 or not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for character in rearranged:
        digits = character if character.isdigit() else str(ord(character) - 55)
        for digit in digits:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def _ssn_valid(value: str) -> bool:
    digits = re.sub(r"[^0-9]", "", value)
    return (
        len(digits) == 9
        and digits[:3] not in {"000", "666"}
        and not digits[:3].startswith("9")
        and digits[3:5] != "00"
        and digits[5:] != "0000"
    )


def _matches(text: str) -> list[_Match]:
    found: list[_Match] = []

    for match in _CREDENTIAL.finditer(text):
        # Keep the credential name visible for operator context, but never expose
        # the matched value in audit data or an enforcement response.
        found.append(_Match(match.start(), match.end(), "credential", match.start(1), match.end(1)))
    for pattern in _CREDENTIAL_FORMATS:
        for match in pattern.finditer(text):
            found.append(_Match(match.start(), match.end(), "credential", match.start(), match.end()))

    iban_candidates = list(_IBAN.finditer(text))

    def overlaps_iban_candidate(start: int, end: int) -> bool:
        return any(start < candidate.end() and candidate.start() < end
                   for candidate in iban_candidates)

    for match in _CARD.finditer(text):
        # Account-number digit groups inside an IBAN-shaped value are not a
        # separate payment-card candidate, even when the IBAN checksum is bad.
        if not overlaps_iban_candidate(match.start(), match.end()) and _luhn_valid(match.group(0)):
            found.append(_Match(match.start(), match.end(), "payment_card", match.start(), match.end()))

    for match in _PAN.finditer(text):
        found.append(_Match(match.start(), match.end(), "pan", match.start(), match.end()))

    for match in iban_candidates:
        if _iban_valid(match.group(0)):
            found.append(_Match(match.start(), match.end(), "iban", match.start(), match.end()))

    for match in _SSN.finditer(text):
        if _ssn_valid(match.group(0)):
            found.append(_Match(match.start(), match.end(), "ssn", match.start(), match.end()))

    for match in _CLOUD_KEY.finditer(text):
        found.append(_Match(match.start(), match.end(), "cloud_key", match.start(), match.end()))

    for match in _PRIVATE_KEY.finditer(text):
        found.append(_Match(match.start(), match.end(), "private_key", match.start(), match.end()))

    for match in _EMAIL.finditer(text):
        found.append(_Match(match.start(), match.end(), "email", match.start(), match.end()))

    for match in _PHONE.finditer(text):
        digits = sum(character.isdigit() for character in match.group(0))
        if 8 <= digits <= 15 and not overlaps_iban_candidate(match.start(), match.end()):
            found.append(_Match(match.start(), match.end(), "phone", match.start(), match.end()))

    # Prefer credential/card/PAN/email spans if detector candidates overlap.
    priority = {
        "private_key": 0,
        "credential": 1,
        "cloud_key": 2,
        "payment_card": 3,
        "pan": 4,
        "iban": 5,
        "ssn": 6,
        "email": 7,
        "phone": 8,
    }
    found.sort(key=lambda item: (item.start, priority[item.detector], -(item.end - item.start)))
    selected: list[_Match] = []
    for candidate in found:
        if selected and candidate.start < selected[-1].end:
            continue
        selected.append(candidate)
    return selected


def _transform_string(
    text: str,
    rules: dict[str, DataProtectionRule],
    channel: Channel,
) -> tuple[str, list[dict[str, Any]], int, bool]:
    if len(text.encode("utf-8")) > _MAX_STRING_BYTES:
        raise DataProtectionError("data_protection_string_limit_exceeded")

    matches = _matches(text)
    if len(matches) > _MAX_FINDINGS:
        raise DataProtectionError("data_protection_finding_limit_exceeded")

    counts: Counter[tuple[str, str, str]] = Counter()
    replacements: list[tuple[int, int, str]] = []
    blocked = False

    for match in matches:
        # Optional detectors are opt-in. A policy that omits one must neither
        # apply its action nor fail because the rule is absent.
        rule = rules.get(match.detector)
        if rule is None:
            continue
        action = rule.input_action if channel == "input" else rule.output_action
        counts[(match.detector, _DETECTOR_CLASSIFICATION[match.detector], action)] += 1
        if action == "block":
            blocked = True
        elif action == "redact":
            replacements.append(
                (match.value_start, match.value_end, f"[REDACTED:{match.detector.upper()}]")
            )

    findings = [
        {
            "detector": detector,
            "classification": classification,
            "action": action,
            "count": count,
        }
        for (detector, classification, action), count in sorted(counts.items())
    ]
    if blocked:
        return text, findings, 0, True

    result = text
    for start, end, replacement in reversed(replacements):
        result = result[:start] + replacement + result[end:]
    return result, findings, len(replacements), False


def _walk(
    value: Any,
    rules: dict[str, DataProtectionRule],
    channel: Channel,
    *,
    depth: int,
    budget: list[int],
) -> tuple[Any, list[dict[str, Any]], int, bool]:
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_DEPTH:
        raise DataProtectionError("data_protection_complexity_limit_exceeded")

    if isinstance(value, str):
        transformed, findings, changed, blocked = _transform_string(value, rules, channel)
        return transformed, findings, changed, blocked

    if value is None or isinstance(value, (bool, int, float)):
        return value, [], 0, False

    if isinstance(value, list):
        result: list[Any] = []
        all_findings: list[dict[str, Any]] = []
        changed = 0
        blocked = False
        for item in value:
            transformed, findings, item_changed, item_blocked = _walk(
                item, rules, channel, depth=depth + 1, budget=budget
            )
            result.append(transformed)
            all_findings.extend(findings)
            changed += item_changed
            blocked = blocked or item_blocked
        return result, all_findings, changed, blocked

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        all_findings = []
        changed = 0
        blocked = False
        for key, item in value.items():
            if not isinstance(key, str):
                raise DataProtectionError("data_protection_non_string_object_key")

            # Inspect object keys as well as values. A sensitive identifier can
            # otherwise be leaked in a JSON key even when every value is clean.
            safe_key, key_findings, key_changed, key_blocked = _transform_string(
                key, rules, channel
            )
            all_findings.extend(key_findings)
            changed += key_changed
            blocked = blocked or key_blocked

            # Numeric card fields otherwise bypass string detectors. Do not coerce
            # identifiers, prices or unrelated numeric values into strings.
            if type(item) in (int, float) and re.sub(r"[^a-z0-9]", "", key.lower()) in {
                "cardnumber", "creditcardnumber", "debitcardnumber", "paymentcardnumber",
                "primaryaccountnumber",
            }:
                rule = rules["payment_card"]
                action = rule.input_action if channel == "input" else rule.output_action
                all_findings.append({
                    "detector": "payment_card", "classification": "restricted",
                    "action": action, "count": 1,
                })
                if action != "redact":
                    blocked = True
                    continue
                transformed_item = "[REDACTED:PAYMENT_CARD]"
                changed += 1
            elif _is_credential_field(key) and item not in ("", None):
                credential_rule = rules["credential"]
                credential_action = (
                    credential_rule.input_action
                    if channel == "input" else credential_rule.output_action
                )
                all_findings.append({
                    "detector": "credential",
                    "classification": "restricted",
                    "action": credential_action,
                    "count": 1,
                })
                if credential_action == "block":
                    blocked = True
                    continue
                if credential_action == "redact":
                    transformed_item = "[REDACTED:CREDENTIAL]"
                    item_changed = 1
                    item_blocked = False
                else:
                    transformed_item, findings, item_changed, item_blocked = _walk(
                        item, rules, channel, depth=depth + 1, budget=budget
                    )
                    all_findings.extend(findings)
                    blocked = blocked or item_blocked
                changed += item_changed
            else:
                transformed_item, findings, item_changed, item_blocked = _walk(
                    item, rules, channel, depth=depth + 1, budget=budget
                )
                all_findings.extend(findings)
                changed += item_changed
                blocked = blocked or item_blocked

            if safe_key in result:
                raise DataProtectionError("data_protection_redaction_key_collision")
            result[safe_key] = transformed_item

        return result, all_findings, changed, blocked

    raise DataProtectionError("data_protection_non_json_value")


def inspect_and_transform(
    policy_definition: Any,
    value: Any,
    *,
    channel: Channel,
    action: str,
) -> DataProtectionResult:
    """Inspect JSON values and return a replacement payload when redaction applies.

    A block must be handled before a protected effect or output release. A
    redacted value must replace the original payload passed to the adapter or
    returned to the client.
    """
    definition = validate_policy_definition(policy_definition)
    if not isinstance(action, str) or not _ACTION_RE.fullmatch(action):
        raise DataProtectionError("data_protection_action_invalid")

    if action not in definition.allowed_actions:
        return DataProtectionResult(
            outcome="block",
            value=None,
            findings=({"detector": "action_policy", "classification": "n/a",
                       "action": "block", "count": 1},),
            reason="enterprise_policy_action_denied",
            changed_values=0,
        )

    rules = {rule.detector: rule for rule in definition.data_protection}
    try:
        transformed, findings, changed, blocked = _walk(
            value, rules, channel, depth=0, budget=[_MAX_NODES]
        )
        canonical_digest(transformed)
    except (InvalidCanonicalValue, TypeError, ValueError) as exc:
        raise DataProtectionError("data_protection_payload_invalid") from exc

    if blocked:
        return DataProtectionResult(
            outcome="block",
            value=None,
            findings=tuple(findings),
            reason="restricted_data_detected",
            changed_values=0,
        )
    outcome: Literal["allow", "redact"] = "redact" if changed else "allow"
    return DataProtectionResult(
        outcome=outcome,
        value=transformed,
        findings=tuple(findings),
        reason="sensitive_data_redacted" if changed else "no_blocking_data_detected",
        changed_values=changed,
    )
