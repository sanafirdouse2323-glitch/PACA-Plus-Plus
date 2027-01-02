from __future__ import annotations

import re
import unicodedata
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

# Leave sentence-ending dots outside the redaction span, including an
# NFKC-expanded ellipsis. Reject a prefix if the token continues after dots.
_EMAIL = re.compile(
    r"(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}"
    r"(?!\.*[A-Z0-9_%+-])",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
# Use the same field-name taxonomy for structured and textual assignments.
# Quoted values may contain spaces and escaped delimiters; unquoted values
# retain the historical minimum length to avoid broadening short-token matches.
_CREDENTIAL_ASSIGNMENT = re.compile(
    r"""(?<![\w-])(?P<key_quote>["']?)(?P<key>[A-Za-z][A-Za-z0-9_-]{0,127})"""
    r"""(?P=key_quote)\s*[:=]\s*(?P<value_quote>["']?)"""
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
_PRIVATE_KEY_MARKER = re.compile(
    r"-----(BEGIN|END) ((?:[A-Z0-9]+(?:-[A-Z0-9]+)* )*PRIVATE KEY)-----"
)


def _private_key_spans(text: str):
    """Scan once. An ambiguous or unfinished block protects the remaining text."""
    opening = None
    for marker in _PRIVATE_KEY_MARKER.finditer(text):
        if opening is None:
            if marker[1] == "BEGIN":
                opening = marker
        elif marker[1] == "BEGIN" or marker[2] != opening[2]:
            break
        else:
            yield opening.start(), marker.end()
            opening = None
    if opening is not None:
        yield opening.start(), len(text)


_MAX_DEPTH = 16
_MAX_NODES = 10_000
_MAX_STRING_BYTES = 100_000
_MAX_TOTAL_STRING_BYTES = 1_048_576  # UTF-8 keys and values per inspection
_MAX_FINDINGS = 500
_FORMAT_CONTROLS = frozenset({
    "\u00ad", "\u034f", "\u061c", "\u200b", "\u200c", "\u200d",
    "\u200e", "\u200f", "\u2060", "\ufeff",
    *map(chr, range(0x202a, 0x202f)),
    *map(chr, range(0x2066, 0x206a)),
})
_NUMERIC_FIELD_DETECTORS = {
    "cardnumber": "payment_card",
    "creditcardnumber": "payment_card",
    "debitcardnumber": "payment_card",
    "paymentcardnumber": "payment_card",
    "primaryaccountnumber": "payment_card",
    "cardnumbers": "payment_card",
    "creditcardnumbers": "payment_card",
    "debitcardnumbers": "payment_card",
    "paymentcardnumbers": "payment_card",
    "primaryaccountnumbers": "payment_card",
    "phone": "phone",
    "phonenumber": "phone",
    "mobile": "phone",
    "mobilenumber": "phone",
    "mobilephone": "phone",
    "telephone": "phone",
    "contactnumber": "phone",
    "phonenumbers": "phone",
    "mobilenumbers": "phone",
    "telephonenumbers": "phone",
    "contactnumbers": "phone",
    "ssn": "ssn",
    "socialsecuritynumber": "ssn",
    "ssns": "ssn",
    "socialsecuritynumbers": "ssn",
}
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


def _normalized_field_name(name: str) -> str:
    detection_name, _ = _detection_view(name)
    return re.sub(r"[^a-z0-9]", "", detection_name.lower())


def _is_credential_field(name: str) -> bool:
    normalized = _normalized_field_name(name)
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


def _detection_view(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Normalize text for detection only and map each detected character to its source span.

    NFKC catches compatibility-form characters. Removing selected invisible
    formatting controls from the detection view catches common obfuscation
    without rewriting a payload when no policy action is required.
    """
    normalized: list[str] = []
    source_spans: list[tuple[int, int]] = []
    for index, character in enumerate(text):
        if character in _FORMAT_CONTROLS:
            continue
        for detected_character in unicodedata.normalize("NFKC", character):
            normalized.append(detected_character)
            source_spans.append((index, index + 1))
    return "".join(normalized), source_spans


def _matches(text: str) -> list[_Match]:
    detection_text, source_spans = _detection_view(text)
    if not detection_text:
        return []

    def original_span(start: int, end: int) -> tuple[int, int]:
        if start < 0 or end <= start or end > len(source_spans):
            raise DataProtectionError("data_protection_detection_span_invalid")
        return source_spans[start][0], source_spans[end - 1][1]

    found: list[_Match] = []

    # Parse assignments once using the common credential-field classifier.
    # Keep delimiters, close escaped quoted values correctly, and fail
    # conservatively on an unterminated quoted value.
    consumed_until = 0
    for match in _CREDENTIAL_ASSIGNMENT.finditer(detection_text):
        if match.start() < consumed_until or not _is_credential_field(match.group("key")):
            continue
        quote = match.group("value_quote")
        start = match.end()
        end = start
        if quote:
            while end < len(detection_text):
                if detection_text[end] == "\\":
                    end = min(end + 2, len(detection_text))
                    continue
                if detection_text[end] == quote:
                    break
                end += 1
            consumed_until = min(end + 1, len(detection_text))
        else:
            while end < len(detection_text) and not (
                detection_text[end].isspace() or detection_text[end] in ",;"
            ):
                end += 1
            consumed_until = end
            if end - start < 8:
                continue
        if end > start:
            span_start, span_end = original_span(match.start(), end)
            value_start, value_end = original_span(start, end)
            found.append(_Match(span_start, span_end, "credential", value_start, value_end))

    for pattern in _CREDENTIAL_FORMATS:
        for match in pattern.finditer(detection_text):
            span_start, span_end = original_span(match.start(), match.end())
            found.append(_Match(span_start, span_end, "credential", span_start, span_end))

    iban_candidates = list(_IBAN.finditer(detection_text))

    for match in _CARD.finditer(detection_text):
        # An IBAN-shaped span (valid or not) cannot exempt an independently
        # checksum-valid card candidate from its configured policy. Evaluate
        # both detectors before choosing block or merging redactions.
        if _luhn_valid(match.group(0)):
            span_start, span_end = original_span(match.start(), match.end())
            found.append(_Match(span_start, span_end, "payment_card", span_start, span_end))

    for match in _PAN.finditer(detection_text):
        span_start, span_end = original_span(match.start(), match.end())
        found.append(_Match(span_start, span_end, "pan", span_start, span_end))

    for match in iban_candidates:
        if _iban_valid(match.group(0)):
            span_start, span_end = original_span(match.start(), match.end())
            found.append(_Match(span_start, span_end, "iban", span_start, span_end))

    for match in _SSN.finditer(detection_text):
        if _ssn_valid(match.group(0)):
            span_start, span_end = original_span(match.start(), match.end())
            found.append(_Match(span_start, span_end, "ssn", span_start, span_end))

    for match in _CLOUD_KEY.finditer(detection_text):
        span_start, span_end = original_span(match.start(), match.end())
        found.append(_Match(span_start, span_end, "cloud_key", span_start, span_end))

    for start, end in _private_key_spans(detection_text):
        span_start, span_end = original_span(start, end)
        found.append(_Match(span_start, span_end, "private_key", span_start, span_end))

    for match in _EMAIL.finditer(detection_text):
        span_start, span_end = original_span(match.start(), match.end())
        found.append(_Match(span_start, span_end, "email", span_start, span_end))

    for match in _PHONE.finditer(detection_text):
        digits = sum(character.isdigit() for character in match.group(0))
        # A shaped or checksum-valid IBAN must not suppress an independent
        # phone rule. This intentionally prefers conservative classification
        # for ambiguous financial/telephone strings.
        if 8 <= digits <= 15:
            span_start, span_end = original_span(match.start(), match.end())
            found.append(_Match(span_start, span_end, "phone", span_start, span_end))

    # Do not discard overlapping matches before evaluating policy. A
    # detector with an allow/redact rule must not hide a different detector
    # whose rule requires blocking, and optional detectors must not mask
    # configured detectors. Deduplicate identical candidates only.
    unique = {(item.detector, item.value_start, item.value_end): item for item in found}
    return sorted(unique.values(), key=lambda item: (
        item.value_start, item.value_end, item.detector
    ))


def _transform_string(
    text: str,
    rules: dict[str, DataProtectionRule],
    channel: Channel,
    byte_budget: list[int],
) -> tuple[str, list[dict[str, Any]], int, bool]:
    if len(text) > _MAX_STRING_BYTES:
        raise DataProtectionError("data_protection_string_limit_exceeded")
    size = len(text.encode("utf-8"))
    if size > _MAX_STRING_BYTES:
        raise DataProtectionError("data_protection_string_limit_exceeded")

    byte_budget[0] -= size
    if byte_budget[0] < 0:
        raise DataProtectionError("data_protection_total_string_limit_exceeded")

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
                (match.value_start, match.value_end, match.detector)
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

    # Resolve overlaps only after every configured policy action has been
    # evaluated. Union overlapping redaction spans so no substring leaks
    # and no replacement is applied using stale offsets.
    priority = {
        "private_key": 0, "credential": 1, "cloud_key": 2,
        "payment_card": 3, "pan": 4, "iban": 5, "ssn": 6,
        "email": 7, "phone": 8,
    }
    merged: list[tuple[int, int, str]] = []
    for start, end, detector in sorted(
        replacements, key=lambda item: (item[0], item[1], priority[item[2]])
    ):
        if merged and start < merged[-1][1]:
            previous_start, previous_end, previous_detector = merged[-1]
            preferred = min(
                previous_detector, detector,
                key=lambda detector: priority[detector],
            )
            merged[-1] = (previous_start, max(previous_end, end), preferred)
        else:
            merged.append((start, end, detector))

    result = text
    for start, end, detector in reversed(merged):
        result = result[:start] + f"[REDACTED:{detector.upper()}]" + result[end:]
    return result, findings, len(merged), False


def _consume_findings(findings: list[dict[str, Any]], budget: list[int]) -> None:
    """Apply one finding ceiling across the complete nested JSON payload."""
    budget[0] -= sum(int(item.get("count", 0)) for item in findings)
    if budget[0] < 0:
        raise DataProtectionError("data_protection_finding_limit_exceeded")


def _numeric_detector_for_field(key: str) -> str | None:
    return _NUMERIC_FIELD_DETECTORS.get(_normalized_field_name(key))


def _walk(
    value: Any,
    rules: dict[str, DataProtectionRule],
    channel: Channel,
    *,
    depth: int,
    budget: list[int],
    finding_budget: list[int],
    byte_budget: list[int],
    numeric_field_detector: str | None = None,
) -> tuple[Any, list[dict[str, Any]], int, bool]:
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_DEPTH:
        raise DataProtectionError("data_protection_complexity_limit_exceeded")

    if isinstance(value, str):
        transformed, findings, changed, blocked = _transform_string(
            value, rules, channel, byte_budget
        )
        _consume_findings(findings, finding_budget)
        return transformed, findings, changed, blocked

    # Named numeric data fields may contain scalars or nested arrays of
    # scalars. Preserve the field classification through arrays; do not infer
    # sensitive semantics for arbitrary numbers or unrelated object fields.
    if type(value) in (int, float) and numeric_field_detector in rules:
        detector = numeric_field_detector
        text = str(value)
        if detector in {"phone", "ssn"} and type(value) is not int:
            detector = None
        if (
            (detector == "ssn" and not _ssn_valid(text))
            or (detector == "phone" and not 8 <= len(re.sub(r"[^0-9]", "", text)) <= 15)
        ):
            detector = None
        if detector is not None:
            rule = rules[detector]
            action = rule.input_action if channel == "input" else rule.output_action
            findings = [{
                "detector": detector,
                "classification": _DETECTOR_CLASSIFICATION[detector],
                "action": action,
                "count": 1,
            }]
            _consume_findings(findings, finding_budget)
            if action == "block":
                return None, findings, 0, True
            if action == "redact":
                return f"[REDACTED:{detector.upper()}]", findings, 1, False
            return value, findings, 0, False

    if value is None or isinstance(value, (bool, int, float)):
        return value, [], 0, False

    if isinstance(value, list):
        result: list[Any] = []
        all_findings: list[dict[str, Any]] = []
        changed = 0
        blocked = False
        for item in value:
            transformed, findings, item_changed, item_blocked = _walk(
                item,
                rules,
                channel,
                depth=depth + 1,
                budget=budget,
                finding_budget=finding_budget,
                byte_budget=byte_budget,
                numeric_field_detector=numeric_field_detector,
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
                key, rules, channel, byte_budget
            )
            _consume_findings(key_findings, finding_budget)
            all_findings.extend(key_findings)
            changed += key_changed
            blocked = blocked or key_blocked

            if _is_credential_field(key) and item not in ("", None):
                credential_rule = rules["credential"]
                credential_action = (
                    credential_rule.input_action
                    if channel == "input" else credential_rule.output_action
                )
                credential_finding = [{
                    "detector": "credential",
                    "classification": "restricted",
                    "action": credential_action,
                    "count": 1,
                }]
                _consume_findings(credential_finding, finding_budget)
                all_findings.extend(credential_finding)
                if credential_action == "block":
                    blocked = True
                    continue
                # A named credential field may also contain a value covered
                # by a stricter configured rule. Inspect its original children
                # before redacting the field; never release the inspected value.
                transformed_item, findings, item_changed, item_blocked = _walk(
                    item,
                    rules,
                    channel,
                    depth=depth + 1,
                    budget=budget,
                    finding_budget=finding_budget,
                    byte_budget=byte_budget,
                )
                all_findings.extend(findings)
                blocked = blocked or item_blocked
                if credential_action == "redact":
                    transformed_item = "[REDACTED:CREDENTIAL]"
                    item_changed = 1
                changed += item_changed
            else:
                transformed_item, findings, item_changed, item_blocked = _walk(
                    item,
                    rules,
                    channel,
                    depth=depth + 1,
                    budget=budget,
                    finding_budget=finding_budget,
                    byte_budget=byte_budget,
                    numeric_field_detector=_numeric_detector_for_field(key),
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
    if not isinstance(channel, str) or channel not in ("input", "output"):
        raise DataProtectionError("data_protection_channel_invalid")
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
            value,
            rules,
            channel,
            depth=0,
            budget=[_MAX_NODES],
            finding_budget=[_MAX_FINDINGS],
            byte_budget=[_MAX_TOTAL_STRING_BYTES],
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

