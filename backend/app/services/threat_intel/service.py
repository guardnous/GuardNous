"""Threat intelligence service — aggregates results from all feeds.

This is the single entry point for all threat-intel operations:
  - enrich_ioc()      → check an IP/domain/hash/URL against all feeds
  - check_reputation() → domain/IP reputation with live probes
  - enrich_cve()      → check a CVE against KEV + EPSS
  - enrich_finding()  → auto-enrich a finding with all relevant context
  - probe_dns()       → live DNS health check
  - probe_tls()       → live TLS certificate check
  - status()          → feed health and freshness
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from .feeds import (
    AbuseChThreatFoxFeed,
    AbuseChURLhausFeed,
    CISAKEVFeed,
    DNSProbe,
    ThreatIndicator,
    TLSProbe,
)

logger = logging.getLogger(__name__)

# ── Singleton registry ──────────────────────────────────────────────

_kev = CISAKEVFeed()
_urlhaus = AbuseChURLhausFeed()
_threatfox = AbuseChThreatFoxFeed()
_dns = DNSProbe()
_tls = TLSProbe()

STALE_HOURS = 6  # re-fetch if older than this


async def refresh_feeds() -> dict:
    """Refresh all cached feeds. Called from Celery beat."""
    kev_count = await _kev.refresh()
    urlhaus_count = await _urlhaus.refresh()
    return {
        "cisa_kev": kev_count,
        "urlhaus": urlhaus_count,
        "refreshed_at": datetime.now(timezone.utc).isoformat(),
    }


async def _ensure_fresh():
    """Auto-refresh if caches are stale (lazy init on first call)."""
    now = datetime.now(timezone.utc)
    if _kev.last_refreshed is None or (now - _kev.last_refreshed).total_seconds() > STALE_HOURS * 3600:
        await _kev.refresh()
    if _urlhaus.last_refreshed is None or (now - _urlhaus.last_refreshed).total_seconds() > STALE_HOURS * 3600:
        await _urlhaus.refresh()


# ── Public API ──────────────────────────────────────────────────────

async def enrich_ioc(ioc_value: str, ioc_type: str = "") -> dict:
    """Enrich an IOC (IP, domain, hash, URL) against all feeds.

    Returns a merged result with sources, confidence, tags, and verdict.
    """
    await _ensure_fresh()

    if not ioc_type:
        ioc_type = _detect_ioc_type(ioc_value)

    indicator = ThreatIndicator(ioc_value=ioc_value, ioc_type=ioc_type)
    sources = []

    # URLhaus (cached, then live if miss)
    if ioc_type in ("ip", "domain"):
        cached = _urlhaus.lookup_host(ioc_value)
        if cached:
            sources.append(cached)
            indicator.malicious = True
            indicator.tags.append("malware-distribution")
        else:
            live = await _urlhaus.lookup_host_live(ioc_value)
            if live:
                sources.append(live)
                if live.get("malicious"):
                    indicator.malicious = True
                    indicator.tags.extend(live.get("tags", []))

    # ThreatFox (always live — small, targeted queries)
    if ioc_type in ("ip", "domain", "hash", "url"):
        tf_result = await _threatfox.lookup_ioc(ioc_value, ioc_type)
        if tf_result:
            sources.append(tf_result)
            indicator.malicious = True
            indicator.tags.append(tf_result.get("threat_type", ""))
            if tf_result.get("malware"):
                indicator.tags.append(tf_result["malware"])
            indicator.first_seen = tf_result.get("first_seen")
            indicator.last_seen = tf_result.get("last_seen")
            indicator.confidence = max(indicator.confidence, tf_result.get("confidence", 0))

    # CISA KEV check for CVE-type IOCs
    feeds_checked = ["abuse.ch/URLhaus", "abuse.ch/ThreatFox"]
    if ioc_type == "cve":
        kev_entry = _kev.lookup(ioc_value)
        if kev_entry:
            sources.append({"feed": "CISA KEV", **kev_entry})
            indicator.malicious = True
            indicator.tags.append("known-exploited")
            if kev_entry.get("known_ransomware", "").lower() == "known":
                indicator.tags.append("ransomware-associated")
        feeds_checked.append("CISA KEV")

    # Confidence scoring
    if indicator.malicious:
        indicator.confidence = max(indicator.confidence, 30 + 20 * len(sources))
        indicator.confidence = min(indicator.confidence, 100)

    indicator.sources = sources
    indicator.tags = list(set(t for t in indicator.tags if t))

    return {
        "data_source": "threat_intel",
        **indicator.to_dict(),
        "verdict": "malicious" if indicator.malicious else "clean",
        "feeds_checked": feeds_checked,
    }


async def check_reputation(target: str) -> dict:
    """Check IP or domain reputation — combines feed lookup with live probes."""
    await _ensure_fresh()

    ioc_type = _detect_ioc_type(target)
    result: dict = {
        "data_source": "threat_intel",
        "target": target,
        "type": ioc_type,
        "malicious": False,
        "risk_score": 0,  # 0-100
        "sources": [],
        "issues": [],
    }

    # Feed checks
    ioc_result = await enrich_ioc(target, ioc_type)
    if ioc_result.get("malicious"):
        result["malicious"] = True
        result["risk_score"] = max(result["risk_score"], ioc_result.get("confidence", 50))
        result["sources"].extend(ioc_result.get("sources", []))

    # Live DNS probe for domains
    if ioc_type == "domain":
        dns_result = await _dns.check_domain(target)
        result["dns"] = dns_result
        if dns_result.get("issues"):
            result["issues"].extend(dns_result["issues"])
            result["risk_score"] = max(result["risk_score"], 20 + 10 * len(dns_result["issues"]))

    # Live TLS probe
    if ioc_type in ("domain", "ip"):
        tls_result = await _tls.check_host(target)
        result["tls"] = tls_result
        if tls_result.get("issues"):
            result["issues"].extend(tls_result["issues"])
            result["risk_score"] = max(result["risk_score"], 30 + 15 * len(tls_result["issues"]))

    result["risk_score"] = min(result["risk_score"], 100)
    return result


async def enrich_cve(cve_id: str) -> dict:
    """Check a CVE against CISA KEV + return enrichment context."""
    await _ensure_fresh()

    result: dict = {
        "cve_id": cve_id,
        "is_kev": False,
        "kev_detail": None,
        "actively_exploited": False,
        "ransomware_associated": False,
    }

    kev_entry = _kev.lookup(cve_id)
    if kev_entry:
        result["is_kev"] = True
        result["actively_exploited"] = True
        result["kev_detail"] = kev_entry
        result["ransomware_associated"] = kev_entry.get("known_ransomware", "").lower() == "known"

    return result


async def enrich_finding(finding_dict: dict) -> dict:
    """Auto-enrich a finding with all relevant threat context.

    Called post-scan to attach threat intel to each finding. Returns
    an enrichment dict suitable for storing in finding.metadata_.
    """
    enrichment: dict = {"enriched_at": datetime.now(timezone.utc).isoformat(), "sources": []}

    # CVE enrichment
    cve_id = finding_dict.get("cve_id")
    if cve_id:
        cve_data = await enrich_cve(cve_id)
        enrichment["cve_intel"] = cve_data
        if cve_data["is_kev"]:
            enrichment["sources"].append("CISA KEV")
            enrichment["actively_exploited"] = True

    # Resource-based enrichment (IP/domain in resource_name or resource_id)
    resource_name = finding_dict.get("resource_name", "")
    resource_id = finding_dict.get("resource_id", "")
    target = _extract_enrichable_target(resource_name) or _extract_enrichable_target(resource_id)
    if target:
        ioc_result = await enrich_ioc(target)
        if ioc_result.get("malicious"):
            enrichment["ioc_intel"] = ioc_result
            enrichment["sources"].append("abuse.ch")

    return enrichment


async def probe_dns(domain: str) -> dict:
    """Live DNS health check for a domain."""
    return await _dns.check_domain(domain)


async def probe_tls(host: str, port: int = 443) -> dict:
    """Live TLS certificate + protocol check for a host."""
    cert = await _tls.check_host(host, port)
    protocols = await _tls.check_protocols(host, port)
    return {
        "data_source": "threat_intel",
        "certificate": cert,
        "protocols": protocols,
        "host": host,
        "port": port,
        "issues": cert.get("issues", []) + protocols.get("issues", []),
    }


async def status() -> dict:
    """Feed health and freshness."""
    return {
        "feeds": {
            "cisa_kev": {
                "last_refreshed": _kev.last_refreshed.isoformat() if _kev.last_refreshed else None,
                "count": _kev.count,
                "healthy": _kev.last_refreshed is not None,
            },
            "urlhaus": {
                "last_refreshed": _urlhaus.last_refreshed.isoformat() if _urlhaus.last_refreshed else None,
                "count": _urlhaus.count,
                "healthy": _urlhaus.last_refreshed is not None,
            },
            "threatfox": {
                "type": "live_query",
                "healthy": True,
            },
        },
        "probes": {
            "dns": {"type": "live", "healthy": True},
            "tls": {"type": "live", "healthy": True},
        },
    }


# ── Helpers ─────────────────────────────────────────────────────────

def _detect_ioc_type(value: str) -> str:
    """Heuristic IOC type detection."""
    import re
    value = value.strip()

    # CVE identifier
    if re.match(r"^CVE-\d{4}-\d{4,}$", value, re.IGNORECASE):
        return "cve"

    # IP address (v4 or v6)
    try:
        import ipaddress
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    # URL
    if value.startswith(("http://", "https://", "ftp://")):
        return "url"

    # Hash (MD5, SHA1, SHA256)
    if re.match(r"^[a-fA-F0-9]{32}$", value):
        return "hash"  # MD5
    if re.match(r"^[a-fA-F0-9]{40}$", value):
        return "hash"  # SHA1
    if re.match(r"^[a-fA-F0-9]{64}$", value):
        return "hash"  # SHA256

    # Domain (fallback)
    if "." in value and not value.startswith("/"):
        return "domain"

    return "unknown"


def _extract_enrichable_target(text: str) -> Optional[str]:
    """Try to extract an IP or domain from a resource identifier."""
    import re
    if not text:
        return None

    # IPv4
    ip_match = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text)
    if ip_match:
        return ip_match.group(1)

    # Domain-like (simple heuristic)
    domain_match = re.search(r"\b([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,})\b", text)
    if domain_match:
        candidate = domain_match.group(1).lower()
        # Skip cloud resource suffixes
        skip = (".amazonaws.com", ".azure.com", ".googleapis.com", ".windows.net")
        if not any(candidate.endswith(s) for s in skip):
            return candidate

    return None
