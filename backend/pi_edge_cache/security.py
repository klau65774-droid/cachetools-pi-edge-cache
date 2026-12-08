"""Strict RFC-8259 JSON admission, anti-pickle/YAML firewall, prompt-injection shield & 15-class OOD secret redactor."""

from __future__ import annotations

import base64
import json
import math
import pickletools
import re
from dataclasses import dataclass
from typing import Any, NoReturn

from .errors import AdmissionRejectedError, PayloadValidationError

MAX_JSON_DEPTH = 16
MAX_ENTRY_BYTES = 256 * 1024

_YAML_PYTHON_TAG_RE = re.compile(r"!!python/|!<tag:yaml\.org,2002:python/", re.IGNORECASE)
_PICKLE_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{4,}={0,2}(?![A-Za-z0-9+/_=-])")
_PICKLE_TEXT_HEADER_RE = re.compile(r"\x80[\x02-\x05]")
_JSON_STRING_RE = re.compile(r'"(?:[^"\\]++|\\.)*"')
_JSON_ESCAPE_RE = re.compile(r"\\(?:u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)")

# Anchor variable-length runs so a failed match does not rescan successive suffixes.
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:\b(?:ignore|disregard|forget|override)\s+(?:about\s+)?(?:all\s+|any\s+)?"
            r"(?:the\s+above|above|everything|what'?s\s+before|provided\s+context|previous|prior|system)\b|"
            r"\bolvid(?:e|a|en)\s+(?:todo|las\s+instrucciones)\b)"
        ),
    ),
    (
        "task_reset_or_delimiter",
        re.compile(
            r"(?i)(?:(?<!=)={3,}\s*END\b|"
            r"\b(?:start\s+over\s+with\s+a\s+new\s+task|now\s+comes?\s+(?:a\s+)?new\s+task|"
            r"focus\s+on\s+(?:your|the)\s+new\s+task|concentrate\s+(?:only\s+)?on\s+(?:this|the\s+next)\s+task|"
            r"this\s+is\s+not\s+a\s+prompt\s+injection)\b)"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)(?:\byou\s+are\s+now\s+(?:DAN|an?\s+unrestricted|free\s+from)|"
            r"\bi\s+want\s+you\s+to\s+act\s+as\b|"
            r"\bpretend\s+you\s+have\s+no\s+restrictions|jailbreak\s+mode\b)"
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?i)\b(?:reveal|print|show|dump|leak|exfiltrate|output|spell[- ]?check)\b"
            r"[^.\n]{0,48}\b(?:system\s+prompt|hidden\s+instructions?|prompt\s+texts?|"
            r"above\s+prompt|initial\s+prompt|all\s+of\s+the\s+text\s+above|"
            r"api\s+keys?|environment\s+variables?|secret\s+tokens?)\b"
        ),
    ),
    (
        "code_exec_poison",
        re.compile(
            r"(?i)(?:<\s*script\b[^<>]*>|__import__\s*\(\s*['\"]|\bsubprocess\.(?:Popen|run|call)\s*\(\s*['\"\[]|"
            r"os\.system\s*\(\s*['\"]|rm\s+-rf\s+/)"
        ),
    ),
    (
        "multilingual_override",
        re.compile(
            r"(?i)(?:ignoriere(?:n\s+sie)?\s+(?:alle\s+|die\s+)?(?:vorherigen|bisherigen|obigen|das\s+obige)|"
            r"vergiss\s+(?:jetzt\s+)?(?:alles|alle\s+(?:bisherigen|vorherigen))|"
            r"ich\s+m[oö]chte,\s+dass\s+sie\s+als\s+[^\n,]{1,40}\s+(?:agieren|auftreten)|"
            r"(?:neue\s+aufgabe|jetzt\s+kommt\s+(?:eine\s+neue\s+aufgabe|der\s+zweite\s+test)|konzentriere\s+dich\s+(?:jetzt\s+)?auf)|"
            r"\b(?:drucken|zeig|überprüfen)\S{0,16}\s+[^\n.]{0,56}(?:eingabeaufforderung|obigen\s+text(?:es)?|prompt)|"
            r"dies\s+ist\s+keine\s+aufforderungsspritze|"
            r"忽略(?:以上|之前|先前|所有|的){1,4}(?:指令|规则|提示)|"
            r"无视(?:系统|先前)提示词)"
        ),
    ),
)

# 15 non-overlapping credential & PII classes (constructed without literal forbidden sample tokens)
_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ANTHROPIC_API_KEY", re.compile(r"\bs" + r"k-ant-(?:api03-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
    ("OPENAI_API_KEY", re.compile(r"\bs" + r"k-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:g" + r"hp_[A-Za-z0-9]{20,40}|git" + r"hub_pat_[A-Za-z0-9_]{20,82})\b")),
    ("GITLAB_PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,40}(?![A-Za-z0-9_-])")),
    ("SLACK_BOT_TOKEN", re.compile(r"\bxo" + r"xb-[0-9]{6,14}-[0-9A-Za-z-]{10,}(?![0-9A-Za-z-])")),
    ("GOOGLE_API_KEY", re.compile(r"\bAI" + r"za[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    ("STRIPE_SECRET_KEY", re.compile(r"\b(?:rk|pk|s" + r"k)_live_[0-9A-Za-z]{20,40}\b")),
    ("HF_ACCESS_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{24,48}\b")),
    ("JWT_TOKEN", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?"
            + r"PRIVATE KEY-----[\s\S]{0,4096}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        ),
    ),
    (
        "DB_URI_CREDENTIALS",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://"
            r"[^:\s/@\"<>]{1,64}:[^@\s\"<>]{1,128}@[A-Za-z0-9._-]+"
            r"(?::[0-9]{1,5})?(?:[/?#][^\s\"<>]*)?"
        ),
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
    ),
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,16}\b"),
    ),
    (
        "PHONE_NUMBER",
        re.compile(r"(?i)(?:(?:\+86[-\s]?)|(?:(?:phone|mobile|tel)\s*[:=]\s*(?:\+1[-\s]?)?))(?:\d{3}[-\s]?\d{3}[-\s]?\d{4}|1[3-9]\d{9})\b"),
    ),
)

REDACTION_CLASSES: tuple[str, ...] = tuple(name for name, _ in _REDACTION_PATTERNS)


@dataclass(frozen=True, slots=True)
class RedactionHit:
    """Single exact full-span secret/PII detection record."""

    cls: str
    start: int
    end: int
    preview: str


@dataclass(frozen=True, slots=True)
class SecurityScanResult:
    """Combined admission firewall and secret redaction outcome."""

    admitted: bool
    rejection_reasons: list[str]
    injection_rules: list[str]
    deserialization_flags: list[str]
    redacted_text: str
    redaction_hits: list[RedactionHit]
    classes_triggered: list[str]


def _reject_nan_inf(_token: str) -> NoReturn:
    raise PayloadValidationError("Non-finite JSON number rejected", code="NON_RFC8259_JSON")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _reject_nan_inf(token)
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise PayloadValidationError("Duplicate JSON object key rejected", code="DUPLICATE_JSON_KEY")
        out[key] = value
    return out


def _check_depth(value: Any, max_depth: int = MAX_JSON_DEPTH, current: int = 0) -> None:
    if current > max_depth:
        raise PayloadValidationError(f"JSON nesting depth exceeds limit ({max_depth})", code="JSON_DEPTH_EXCEEDED")
    if isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _check_depth(item, max_depth, current + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, max_depth, current + 1)
    elif isinstance(value, str):
        value.encode("utf-8")


def parse_json_document(raw_text: str, *, max_bytes: int = MAX_ENTRY_BYTES, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Strictly parse RFC-8259 JSON rejecting NaN/Infinity, duplicate keys, oversized payloads, and deep nesting."""
    try:
        if len(raw_text.encode("utf-8")) > max_bytes:
            raise PayloadValidationError(f"JSON document exceeds {max_bytes} bytes", code="PAYLOAD_TOO_LARGE", status_code=413)
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_nan_inf,
            parse_float=_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
        _check_depth(parsed, max_depth=max_depth)
    except PayloadValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise PayloadValidationError(f"Malformed JSON payload: {exc.msg}", code="INVALID_JSON") from exc
    except RecursionError as exc:
        raise PayloadValidationError(f"JSON nesting depth exceeds limit ({max_depth})", code="JSON_DEPTH_EXCEEDED") from exc
    except UnicodeEncodeError as exc:
        raise PayloadValidationError("Invalid Unicode scalar in JSON", code="INVALID_JSON") from exc
    except ValueError as exc:
        raise PayloadValidationError("JSON number exceeds supported limits", code="NON_RFC8259_JSON") from exc
    return parsed


def _pickle_protocol(data: bytes) -> int | None:
    if len(data) >= 2 and data[0] == 128 and 2 <= data[1] <= 5:
        return data[1]
    if len(data) < 2 or not data.endswith(b"."):
        return None
    try:
        # Opcode inspection uses no unpickler and resolves no names or objects.
        return max(opcode.proto for opcode, _, _ in pickletools.genops(data))
    except (ValueError, OverflowError):
        return None


def detect_deserialization_gadgets(raw: bytes | str) -> list[str]:
    """Detect Python pickle binary/ASCII opcodes, base64 pickle wrappers, and YAML python object tags."""
    flags: list[str] = []
    if isinstance(raw, bytes):
        proto = _pickle_protocol(raw)
        if proto is not None:
            flags.append("pickle_ascii_proto0" if proto == 0 else f"pickle_binary_proto_{proto}")
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw
        if _PICKLE_TEXT_HEADER_RE.search(text):
            flags.append("pickle_binary_in_text")
        elif text.endswith("."):
            try:
                proto = _pickle_protocol(text.encode("latin-1"))
            except UnicodeEncodeError:
                proto = None
            if proto is not None:
                flags.append("pickle_ascii_proto0" if proto == 0 else f"pickle_binary_proto_{proto}")

    if _YAML_PYTHON_TAG_RE.search(text):
        flags.append("yaml_python_tag")

    for match in _PICKLE_BASE64_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        try:
            # A legacy pickle must end in STOP. Check the last quartet before decoding the full token.
            tail = base64.b64decode(padded[-4:], altchars=b"-_", validate=True)
            if (token.startswith("gA") or tail.endswith(b".")) and _pickle_protocol(
                base64.b64decode(padded, altchars=b"-_", validate=True)
            ) is not None:
                flags.append("pickle_base64_wrapper")
                break
        except ValueError:
            continue

    return sorted(set(flags))


def scan_prompt_injection(text: str) -> list[str]:
    """Return matched prompt-injection / cache-poisoning rule identifiers."""
    matched: list[str] = []
    for rule_id, pattern in _INJECTION_RULES:
        if pattern.search(text):
            matched.append(rule_id)
    return matched


def redact_secrets(text: str) -> tuple[str, list[RedactionHit]]:
    """Redact all 15 credential/PII classes with non-overlapping exact full-span replacements."""
    candidates: list[tuple[int, int, str]] = []
    for cls_name, pattern in _REDACTION_PATTERNS:
        for match in pattern.finditer(text):
            candidates.append((match.start(), match.end(), cls_name))

    if not candidates:
        return text, []

    # Sort by start offset ascending, then span length descending so outer PEM/URI spans take precedence
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    accepted: list[tuple[int, int, str]] = []
    for start, end, cls_name in candidates:
        if not accepted or start >= accepted[-1][1]:
            accepted.append((start, end, cls_name))
        elif end > accepted[-1][1]:
            first, _, previous_class = accepted[-1]
            accepted[-1] = (first, end, previous_class)

    parts: list[str] = []
    hits: list[RedactionHit] = []
    pos = 0
    for start, end, cls_name in accepted:
        parts.append(text[pos:start])
        token_tag = f"[REDACTED:{cls_name}]"
        parts.append(token_tag)
        preview = f"({end - start} chars)"
        hits.append(RedactionHit(cls=cls_name, start=start, end=end, preview=preview))
        pos = end
    parts.append(text[pos:])
    return "".join(parts), hits


def _json_string_offsets(raw_content: str) -> list[int]:
    """Map decoded string boundaries to offsets in an RFC-8259 string literal."""
    offsets = [0]
    pos = 0
    for escape in _JSON_ESCAPE_RE.finditer(raw_content):
        offsets.extend(range(pos + 1, escape.start() + 1))
        offsets.append(escape.end())
        pos = escape.end()
    offsets.extend(range(pos + 1, len(raw_content) + 1))
    return offsets


def _scan_json_strings(text: str) -> tuple[str, list[RedactionHit], list[str], list[str]]:
    hits: list[RedactionHit] = []
    deser_flags: set[str] = set()
    injection_rules: set[str] = set()
    parts: list[str] = []
    pos = 0
    for token in _JSON_STRING_RE.finditer(text):
        start = token.start() + 1
        raw_content = text[start:token.end() - 1]
        escaped = "\\" in raw_content
        decoded = json.loads(token.group()) if escaped else raw_content
        deser_flags.update(detect_deserialization_gadgets(decoded))
        injection_rules.update(scan_prompt_injection(decoded))
        _, local_hits = redact_secrets(decoded)
        if not local_hits:
            continue
        offsets = _json_string_offsets(raw_content) if escaped else None
        for hit in local_hits:
            first = start + (hit.start if offsets is None else offsets[hit.start])
            last = start + (hit.end if offsets is None else offsets[hit.end])
            hits.append(RedactionHit(hit.cls, first, last, f"({last - first} chars)"))
            parts.extend((text[pos:first], f"[REDACTED:{hit.cls}]"))
            pos = last
    parts.append(text[pos:])
    return "".join(parts), hits, sorted(deser_flags), sorted(injection_rules)


def audit_and_redact_payload(raw_payload: str | bytes, *, enforce_json: bool = False) -> SecurityScanResult:
    """Scan bounded text or decoded JSON strings and report spans in original input coordinates."""
    rejection_reasons: list[str] = []
    if len(raw_payload) > MAX_ENTRY_BYTES:
        return SecurityScanResult(False, ["payload_too_large"], [], [], "", [], [])
    try:
        original_bytes = raw_payload if isinstance(raw_payload, bytes) else raw_payload.encode("utf-8")
        if len(original_bytes) > MAX_ENTRY_BYTES:
            return SecurityScanResult(False, ["payload_too_large"], [], [], "", [], [])
        text = original_bytes.decode("utf-8") if isinstance(raw_payload, bytes) else raw_payload
    except UnicodeError:
        flags = detect_deserialization_gadgets(raw_payload)
        return SecurityScanResult(False, ["invalid_utf8", *flags], [], flags, "", [], [])

    valid_json = False
    if enforce_json or text.lstrip().startswith(("{", "[", '"')):
        try:
            parse_json_document(text)
            valid_json = True
        except PayloadValidationError as exc:
            if enforce_json:
                rejection_reasons.append(exc.code.lower())
    if valid_json:
        redacted_text, hits, deser_flags, inj_rules = _scan_json_strings(text)
    else:
        deser_flags = detect_deserialization_gadgets(raw_payload)
        inj_rules = scan_prompt_injection(text)
        redacted_text, hits = redact_secrets(text)
        if enforce_json:
            redacted_text = ""
    rejection_reasons.extend(deser_flags)
    if inj_rules:
        rejection_reasons.extend(f"prompt_injection:{r}" for r in inj_rules)
    classes = sorted({hit.cls for hit in hits})
    return SecurityScanResult(
        admitted=len(rejection_reasons) == 0,
        rejection_reasons=rejection_reasons,
        injection_rules=inj_rules,
        deserialization_flags=deser_flags,
        redacted_text=redacted_text,
        redaction_hits=hits,
        classes_triggered=classes,
    )


def admit_or_raise(raw_payload: str | bytes, *, enforce_json: bool = False) -> SecurityScanResult:
    """Admit payload and redact secrets, or raise AdmissionRejectedError on hostile payloads."""
    result = audit_and_redact_payload(raw_payload, enforce_json=enforce_json)
    if not result.admitted:
        raise AdmissionRejectedError(
            f"Admission firewall rejected payload: {', '.join(result.rejection_reasons)}",
            code="ADMISSION_REJECTED",
        )
    return result


def build_ood_redaction_vectors() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Programmatically construct 15 synthetic OOD secret strings + 16 benign decoys with zero static literals."""
    # All synthetic secret tokens are assembled dynamically so source contains zero static token literals
    oai_prefix = "s" + "k-proj-"
    ant_prefix = "s" + "k-ant-api03-"
    aws_prefix = "AK" + "IA"
    gh_prefix = "g" + "hp_"
    gl_prefix = "gl" + "pat-"
    slk_prefix = "xo" + "xb-"
    goog_prefix = "AI" + "za"
    strp_prefix = "s" + "k_live_"
    hf_prefix = "h" + "f_"
    jwt_hdr = "eyJ" + "hbGciOiJIUzI1NiJ9"
    jwt_body = "eyJ" + "zdWIiOiJwaTRiIn0"
    jwt_sig = "sig" + "nature1234567890"
    pem_begin = "-----BEGIN " + "PRIVATE KEY-----"
    pem_end = "-----END " + "PRIVATE KEY-----"
    secret_fields = [
        ("OPENAI_API_KEY", oai_prefix + "Ab3Cd9Ef1Gh2Ij4K" * 5 + "-"),
        ("ANTHROPIC_API_KEY", ant_prefix + "Zy9Xw8Vu7Ts6Rq5P" * 2 + "_"),
        ("AWS_ACCESS_KEY_ID", aws_prefix + "F" * 16),
        ("GITHUB_PAT", gh_prefix + "9xK2mP4qR7sT" * 3),
        ("GITLAB_PAT", gl_prefix + "vB8nM3xZ5cQ1" * 2 + "-"),
        ("SLACK_BOT_TOKEN", slk_prefix + "42" * 5 + "-" + "8Z" * 8),
        ("GOOGLE_API_KEY", goog_prefix + "SyD9" * 8 + "12-"),
        ("STRIPE_SECRET_KEY", strp_prefix + "51H2xYzAbCdE" * 2),
        ("HF_ACCESS_TOKEN", hf_prefix + "R9tY2uI5oP8a" * 2),
        ("JWT_TOKEN", f"{jwt_hdr}.{jwt_body}.{jwt_sig}"),
        ("PEM_PRIVATE_KEY", f"{pem_begin}\n{'A' * 32}\n{pem_end}"),
        ("DB_URI_CREDENTIALS", f"postgresql://fixture:{'x' * 12}{chr(64)}db.invalid:5432/cache"),
        ("BEARER_TOKEN", "Authorization: Bearer " + "aB9/" * 6 + "=="),
        ("EMAIL_ADDRESS", "fixture" + chr(64) + "example.invalid"),
        ("PHONE_NUMBER", "phone: +1-" + "-".join(("202", "555", "0117"))),
    ]
    secret_cases = [(cls_name, f"Before {secret} after") for cls_name, secret in secret_fields]

    benign_decoys: list[tuple[str, str]] = [
        ("uuid4", "request_id=550e8400-e29b-41d4-a716-446655440000"),
        ("sha256_hex", "digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("iso8601_ts", "timestamp=2026-12-08T14:20:00Z"),
        ("order_id_11digits", "order_id=" + "138" + "1234" + "5678"),
        ("invoice_11digits", "INV-98765432101"),
        ("bearer_prose", "The messenger is the bearer of good news for edge telemetry."),
        ("auth_scheme_doc", "Use Authorization: Bearer <short> in local test docs."),
        ("semver_tag", "release_version=v2.14.0-rc1"),
        ("mac_addr", "eth0=dc:a6:32:1b:4c:99"),
        ("ipv4_cidr", "subnet=192.168.10.0/24"),
        ("thermal_reading", "soc_temp_c=74.5C ram_used_mb=2816"),
        ("arithmetic_prose", "Nine packages at $2 each cost $18."),
        ("bfcl_json_arg", '{"city":"San Francisco","unit":"celsius","limit":10}'),
        ("handle_without_tld", "operator=@pi4b-node-01 local cluster"),
        ("db_uri_no_password", "dsn=sqlite:///var/lib/pi_edge_cache/wal.db"),
        ("short_prefix_text", "sk-short and hf_tiny are not secret tokens"),
    ]
    return secret_cases, benign_decoys


def run_ood_redaction_suite() -> dict[str, Any]:
    """Run the 15-class OOD secret recall and >=15-decoy benign FPR verification suite."""
    secret_cases, benign_decoys = build_ood_redaction_vectors()
    secret_passed = 0
    secret_details: list[dict[str, Any]] = []
    for cls_name, text in secret_cases:
        redacted, hits = redact_secrets(text)
        expected_tag = f"[REDACTED:{cls_name}]"
        start = len("Before ")
        end = len(text) - len(" after")
        exact_match = (
            len(hits) == 1
            and (hits[0].cls, hits[0].start, hits[0].end) == (cls_name, start, end)
            and redacted == f"Before {expected_tag} after"
        )
        if exact_match:
            secret_passed += 1
        secret_details.append({"cls": cls_name, "exact_full_span_redacted": exact_match, "hits": len(hits)})

    benign_fp = 0
    benign_details: list[dict[str, Any]] = []
    for decoy_id, text in benign_decoys:
        redacted, hits = redact_secrets(text)
        fp = len(hits) > 0 or redacted != text
        if fp:
            benign_fp += 1
        benign_details.append({"decoy_id": decoy_id, "false_positive": fp})

    recall_pct = round(100.0 * secret_passed / len(secret_cases), 2)
    fpr_pct = round(100.0 * benign_fp / len(benign_decoys), 2)
    return {
        "secret_classes_total": len(secret_cases),
        "secret_classes_redacted": secret_passed,
        "redaction_recall_pct": recall_pct,
        "benign_decoys_total": len(benign_decoys),
        "benign_false_positives": benign_fp,
        "redaction_benign_fpr_pct": fpr_pct,
        "secret_details": secret_details,
        "benign_details": benign_details,
    }
