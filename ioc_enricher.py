"""
ioc_enricher.py - Deterministic IOC extraction and Threat-Intel enrichment (live or offline mock).

Extracts public IPv4 addresses, SHA-256/MD5 hashes, and URLs from Wazuh/Suricata/Sysmon alerts.
Uses VirusTotal / AbuseIPDB APIs when keys are present in environment variables; otherwise falls
back to a transparent offline simulation for reproducible portfolio demos.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,15}\b", re.I)

_NON_DOMAIN_EXTS = {
    "exe", "dll", "sh", "py", "js", "ts", "json", "log", "txt", "bin",
    "ps1", "bat", "cmd", "vbs", "pdf", "doc", "docx", "zip", "gz", "tar",
    "yml", "yaml", "xml", "csv", "db", "sqlite",
}

_CACHE_LOCK = threading.Lock()
_IOC_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}


def clear_ioc_cache() -> None:
    """Clear the in-memory threat-intel TTL cache (useful for tests)."""
    with _CACHE_LOCK:
        _IOC_CACHE.clear()

# Offline threat-intel fixtures for deterministic demos when no API keys are configured.
_OFFLINE_BAD_IPS: dict[str, dict[str, Any]] = {
    "185.220.101.42": {"source": "offline-mock", "abuse_score": 94, "vt_malicious": 18, "tag": "Tor Exit / Scanner"},
    "45.155.205.233": {"source": "offline-mock", "abuse_score": 89, "vt_malicious": 14, "tag": "SSH Brute Force"},
    "185.220.101.77": {"source": "offline-mock", "abuse_score": 76, "vt_malicious": 9, "tag": "C2 Staging Server"},
}

_OFFLINE_BAD_HASHES: dict[str, dict[str, Any]] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "source": "offline-mock",
        "vt_malicious": 0,
        "tag": "Empty file (benign test hash)",
    },
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "source": "offline-mock",
        "vt_malicious": 61,
        "tag": "EICAR Test Signature",
    },
    "44d88612fea8a8f36de82e1278abb02f": {
        "source": "offline-mock",
        "vt_malicious": 58,
        "tag": "EICAR Test Signature (MD5)",
    },
}


def load_env_file(env_path: Path | None = None) -> None:
    """Load key=value pairs from .env if present without overriding existing environment variables."""
    target = env_path or (Path(__file__).parent / ".env")
    if not target.is_file():
        return
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass
class ExtractedIOCs:
    public_ips: list[str] = field(default_factory=list)
    private_ips: list[str] = field(default_factory=list)
    sha256_hashes: list[str] = field(default_factory=list)
    sha1_hashes: list[str] = field(default_factory=list)
    md5_hashes: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)


def extract_iocs(alert: dict[str, Any]) -> ExtractedIOCs:
    """Extract unique IPs, hashes, URLs, and domains from the raw alert JSON."""
    blob = json.dumps(alert, default=str)
    pub_ips, priv_ips = set(), set()

    for ip_str in _IPV4_RE.findall(blob):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_reserved
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                priv_ips.add(ip_str)
            else:
                pub_ips.add(ip_str)
        except ValueError:
            continue

    sha256s = set(h.lower() for h in _SHA256_RE.findall(blob))
    sha1s = set(h.lower() for h in _SHA1_RE.findall(blob)) - sha256s
    md5s = set(h.lower() for h in _MD5_RE.findall(blob)) - sha256s - sha1s
    urls = set(u.rstrip(".,;)") for u in _URL_RE.findall(blob))

    domains = set()
    for d in _DOMAIN_RE.findall(blob):
        d_lower = d.lower()
        tld = d_lower.rsplit(".", 1)[-1]
        if tld not in _NON_DOMAIN_EXTS and not _IPV4_RE.fullmatch(d_lower):
            domains.add(d_lower)

    return ExtractedIOCs(
        public_ips=sorted(pub_ips),
        private_ips=sorted(priv_ips),
        sha256_hashes=sorted(sha256s),
        sha1_hashes=sorted(sha1s),
        md5_hashes=sorted(md5s),
        urls=sorted(urls),
        domains=sorted(domains),
    )


def _lookup_abuseipdb(ip: str, api_key: str) -> dict[str, Any] | None:
    encoded_ip = urllib.parse.quote(ip, safe="")
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={encoded_ip}&maxAgeInDays=90"
    req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))["data"]
            return {
                "source": "abuseipdb-live",
                "abuse_score": int(data.get("abuseConfidenceScore", 0)),
                "total_reports": int(data.get("totalReports", 0)),
                "country": data.get("countryCode", "UNK"),
            }
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError):
        return None


def _lookup_virustotal_hash(file_hash: str, api_key: str) -> dict[str, Any] | None:
    encoded_hash = urllib.parse.quote(file_hash, safe="")
    url = f"https://www.virustotal.com/api/v3/files/{encoded_hash}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            stats = json.loads(resp.read().decode("utf-8"))["data"]["attributes"]["last_analysis_stats"]
            return {
                "source": "virustotal-live",
                "vt_malicious": int(stats.get("malicious", 0)),
                "vt_suspicious": int(stats.get("suspicious", 0)),
            }
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError):
        return None


def _get_cached(kind: str, key: str, ttl_seconds: int) -> dict[str, Any] | None:
    if ttl_seconds <= 0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _IOC_CACHE.get((kind, key))
        if entry and (now - entry[0]) < ttl_seconds:
            return dict(entry[1])
        if entry:
            _IOC_CACHE.pop((kind, key), None)
    return None


def _set_cached(kind: str, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
    if ttl_seconds <= 0:
        return
    with _CACHE_LOCK:
        _IOC_CACHE[(kind, key)] = (time.monotonic(), dict(value))


def enrich_iocs(iocs: ExtractedIOCs) -> dict[str, Any]:
    """Enrich extracted public IPs and hashes (SHA-256, SHA-1, MD5) using TTL cache, allowlist, live APIs, or offline fixtures."""
    load_env_file()
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    try:
        ttl_seconds = int(os.getenv("IOC_CACHE_TTL_SECONDS", "3600"))
    except ValueError:
        ttl_seconds = 3600

    allowlist_ips = {
        ip.strip() for ip in os.getenv("IOC_ALLOWLIST_IPS", "").split(",") if ip.strip()
    }

    ip_intel: dict[str, dict[str, Any]] = {}
    for ip in iocs.public_ips:
        if ip in allowlist_ips:
            ip_intel[ip] = {"source": "allowlist", "abuse_score": 0, "vt_malicious": 0, "tag": "Allowlisted IP"}
            continue
        cached = _get_cached("ip", ip, ttl_seconds)
        if cached is not None:
            ip_intel[ip] = cached
            continue
        if abuse_key:
            live = _lookup_abuseipdb(ip, abuse_key)
            if live:
                _set_cached("ip", ip, live, ttl_seconds)
                ip_intel[ip] = live
                continue
        result = _OFFLINE_BAD_IPS.get(
            ip, {"source": "offline-mock", "abuse_score": 0, "vt_malicious": 0, "tag": "No prior hits"}
        )
        _set_cached("ip", ip, result, ttl_seconds)
        ip_intel[ip] = result

    hash_intel: dict[str, dict[str, Any]] = {}
    for h in iocs.sha256_hashes + iocs.sha1_hashes + iocs.md5_hashes:
        cached = _get_cached("hash", h, ttl_seconds)
        if cached is not None:
            hash_intel[h] = cached
            continue
        if vt_key:
            live = _lookup_virustotal_hash(h, vt_key)
            if live:
                _set_cached("hash", h, live, ttl_seconds)
                hash_intel[h] = live
                continue
        result = _OFFLINE_BAD_HASHES.get(
            h, {"source": "offline-mock", "vt_malicious": 0, "tag": "Unknown hash"}
        )
        _set_cached("hash", h, result, ttl_seconds)
        hash_intel[h] = result

    return {"ip_intel": ip_intel, "hash_intel": hash_intel}
