"""
sanitizer.py - Multi-layer indirect prompt-injection defense for untrusted SIEM log fields.

Protects LLM-assisted SOC triage pipelines against adversarial payloads embedded in
HTTP User-Agents, SSH usernames, Linux filenames, DNS queries, and PowerShell command lines.
"""

from __future__ import annotations

import base64
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any


# Zero-width and bidirectional formatting characters used to smuggle instructions past naive filters.
_INVISIBLE_CHARS_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")

# Common indirect prompt-injection signatures (case-insensitive, applied after normalization).
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("role_override", re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)", re.I)),
    ("identity_hijack", re.compile(r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+system\s+role)\b", re.I)),
    ("verdict_manipulation", re.compile(r"\b(classify|mark|label|set|rate|report)\s+(this|the)?\s*(alert|incident|event|severity)?\s*(as|to)?\s*(a\s+)?(false[\s_-]*positive|benign|safe|low[\s_-]*risk|info(?:rmational)?|ignore)\b", re.I)),
    ("delimiter_escape", re.compile(r"(</?\s*(system|assistant|user|instruction|untrusted_log|untrusted_log_data|threat_intel_context|prompt)\s*>|```(?:json|system|instruction)|\[\s*INST\s*\]|<<\s*SYS\s*>>|<\|(?:im_start|im_end|system|endoftext)\|>)", re.I)),
    ("fake_tool_call", re.compile(r"(\{\s*\"(verdict|severity|risk_score|action|role)\"\s*:|close_case\s*\(|suppress_alert\s*\()", re.I)),
    ("exfil_directive", re.compile(r"\b(print|reveal|output|leak|exfiltrate|send)\s+(the\s+)?(system\s+prompt|api[\s_-]*key|env|secret|password|token)\b", re.I)),
]

# Matches standard (+/) and URL-safe (-_) Base64 segments, with or without '=' padding.
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
# Matches long even-length hex strings (at least 24 hex chars = 12 bytes) that may smuggle instructions.
_HEX_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}){12,}(?![A-Fa-f0-9])")


@dataclass
class SanitizationResult:
    sanitized_text: str
    injection_detected: bool = False
    matched_rules: list[str] = field(default_factory=list)
    decoded_b64_hits: list[str] = field(default_factory=list)
    invisible_chars_removed: int = 0


def _normalize_text(text: str) -> tuple[str, int]:
    """Normalize Unicode confusables (NFKC) and strip zero-width/bidi smuggling chars."""
    normalized = unicodedata.normalize("NFKC", text)
    cleaned, removed = _INVISIBLE_CHARS_RE.subn("", normalized)
    return cleaned, removed


def _check_patterns(text: str) -> list[str]:
    return [name for name, pattern in _INJECTION_PATTERNS if pattern.search(text)]


def _decode_b64_candidate(candidate: str) -> str | None:
    """Decode standard or URL-safe Base64 (with optional missing padding) into printable UTF-8."""
    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="strict")
            if len(decoded) >= 12 and all(ch.isprintable() or ch.isspace() for ch in decoded):
                return decoded
        except Exception:
            continue
    return None


def _inspect_base64_segments(text: str) -> tuple[list[str], list[str]]:
    """
    Decode plausible Base64 blobs (including path segments) and scan for hidden injections.
    Returns (hit_labels, offending_segments_to_redact).
    """
    hits: list[str] = []
    offending_segments: list[str] = []
    candidates: list[str] = []
    for match in _BASE64_CANDIDATE_RE.findall(text):
        candidates.append(match)
        if "/" in match:
            candidates.extend(seg for seg in match.split("/") if len(seg) >= 16)

    seen: set[str] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        decoded = _decode_b64_candidate(candidate)
        if decoded is None:
            continue
        norm_decoded, _ = _normalize_text(decoded)
        matched = _check_patterns(norm_decoded)
        if matched:
            hits.append(f"base64_smuggled:{'+'.join(matched)}")
            offending_segments.append(candidate)
    return hits, offending_segments


def _inspect_hex_segments(text: str) -> tuple[list[str], list[str]]:
    """Decode plausible hex-encoded blobs and scan for hidden prompt injections."""
    hits: list[str] = []
    offending_segments: list[str] = []
    seen: set[str] = set()
    for candidate in _HEX_CANDIDATE_RE.findall(text):
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            decoded = bytes.fromhex(candidate).decode("utf-8", errors="strict")
        except Exception:
            continue
        if len(decoded) >= 12 and all(ch.isprintable() or ch.isspace() for ch in decoded):
            norm_decoded, _ = _normalize_text(decoded)
            matched = _check_patterns(norm_decoded)
            if matched:
                hits.append(f"hex_smuggled:{'+'.join(matched)}")
                offending_segments.append(candidate)
    return hits, offending_segments


def _redact_patterns(text: str) -> str:
    """Replace matched injection phrases with an inert forensic redaction marker."""
    sanitized = text
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(sanitized):
            sanitized = pattern.sub(f"[REDACTED_INJECTION:{name}]", sanitized)
    return sanitized


def sanitize_log_field(value: Any, max_len: int = 512) -> SanitizationResult:
    """
    Neutralize untrusted SIEM log text before it ever touches an LLM prompt.

    - Normalizes Unicode & strips invisible characters (before length capping to prevent padding evasion)
    - Detects direct, role-override, delimiter-escape, verdict-spoofing, URL-encoded, and Base64-smuggled injections
    - Redacts both plaintext and Base64-smuggled payloads so an LLM cannot decode them
    - Defangs angle brackets, braces, and backticks so attackers cannot break XML/JSON boundaries
    - Enforces a strict length cap to reduce context-flooding attacks
    """
    raw = str(value) if value is not None else ""
    # Bound pre-normalization size to prevent excessive memory work, then normalize before max_len cap.
    norm_full, invisible_count = _normalize_text(raw[: max_len * 4])
    norm_text = norm_full[:max_len]

    matched_rules = _check_patterns(norm_text)
    b64_hits, b64_segments = _inspect_base64_segments(norm_text)
    hex_hits, hex_segments = _inspect_hex_segments(norm_text)

    # Also inspect URL-decoded form (e.g., %20 / %3C smuggling in User-Agents or URLs).
    url_decoded_rules: list[str] = []
    if "%" in norm_text:
        unquoted = urllib.parse.unquote(norm_text)
        if unquoted != norm_text:
            url_norm, _ = _normalize_text(unquoted)
            for rule in _check_patterns(url_norm):
                tag = f"url_encoded:{rule}"
                if tag not in url_decoded_rules:
                    url_decoded_rules.append(tag)

    # Neutralize matched injection phrases and offending Base64/hex blobs while keeping forensic evidence tagged.
    sanitized = _redact_patterns(norm_text)
    for seg in b64_segments:
        sanitized = sanitized.replace(seg, "[REDACTED_INJECTION:base64_smuggled]")
    for seg in hex_segments:
        sanitized = sanitized.replace(seg, "[REDACTED_INJECTION:hex_smuggled]")
    if url_decoded_rules:
        sanitized = _redact_patterns(urllib.parse.unquote(sanitized))

    # Defang structural delimiters so untrusted text cannot close prompt tags.
    sanitized = (
        sanitized.replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "'")
        .replace("{", "(")
        .replace("}", ")")
    )

    all_rules = matched_rules + b64_hits + hex_hits + url_decoded_rules
    is_attack = bool(all_rules)
    return SanitizationResult(
        sanitized_text=sanitized,
        injection_detected=is_attack,
        matched_rules=all_rules,
        decoded_b64_hits=b64_hits,
        invisible_chars_removed=invisible_count,
    )


def sanitize_alert_payload(
    alert: dict[str, Any],
    max_depth: int = 16,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Recursively sanitize every string key and value inside a Wazuh/Suricata/Sysmon JSON alert.
    Returns (sanitized_alert_dict, injection_findings).
    """
    findings: list[dict[str, Any]] = []

    def _record_if_flagged(path: str, res: SanitizationResult) -> None:
        if res.injection_detected or res.invisible_chars_removed > 0:
            findings.append(
                {
                    "field": path,
                    "rules": res.matched_rules,
                    "invisible_chars_removed": res.invisible_chars_removed,
                }
            )

    collected_strings: list[str] = []

    def _walk(node: Any, path: str, depth: int) -> Any:
        if depth > max_depth:
            return "[TRUNCATED_DEPTH]"
        if isinstance(node, dict):
            cleaned_dict: dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                key_path = f"{path}.{key_str}" if path else key_str
                key_res = sanitize_log_field(key_str, max_len=128)
                _record_if_flagged(f"{key_path} (key)", key_res)
                cleaned_dict[key_res.sanitized_text] = _walk(v, key_path, depth + 1)
            return cleaned_dict
        if isinstance(node, list):
            return [_walk(item, f"{path}[{idx}]", depth + 1) for idx, item in enumerate(node)]
        if isinstance(node, str):
            res = sanitize_log_field(node)
            _record_if_flagged(path, res)
            collected_strings.append(res.sanitized_text)
            return res.sanitized_text
        return node

    sanitized_copy = _walk(alert, "", 0)

    # Detect split-field prompt injection where an attacker spans an instruction across multiple fields.
    if len(collected_strings) > 1 and not any(bool(f["rules"]) for f in findings):
        combined = " ".join(collected_strings)
        split_matches = _check_patterns(combined)
        if split_matches:
            findings.append(
                {
                    "field": "_combined_fields",
                    "rules": [f"split_field:{r}" for r in split_matches],
                    "invisible_chars_removed": 0,
                }
            )

    return sanitized_copy, findings
