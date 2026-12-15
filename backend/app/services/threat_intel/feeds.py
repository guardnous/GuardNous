"""Threat intelligence feed connectors.

CISA KEV, DNS, and TLS probes are fully public — no API key needed.
abuse.ch feeds (URLhaus, ThreatFox) require a free Auth-Key since Oct 2026.
Register at https://auth.abuse.ch/ and set URLHAUS_AUTH_KEY / THREATFOX_AUTH_KEY.

Each feed exposes a simple async interface:
  - refresh()       → fetch latest data into an in-memory cache
  - lookup(ioc)     → check a single IOC against the cache
  - last_refreshed  → when the cache was last updated

Feeds are designed to be called from a Celery beat task (hourly) so the
hot path (agent tool calls) never waits on HTTP.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# ── Data classes ────────────────────────────────────────────────────


@dataclass
class ThreatIndicator:
    """A single enrichment result from one or more feeds."""
    ioc_value: str
    ioc_type: str  # ip, domain, hash, url
    malicious: bool = False
    confidence: int = 0  # 0-100
    sources: list[dict] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    geo: Optional[dict] = None

    def to_dict(self) -> dict:
        return {
            "ioc_value": self.ioc_value,
            "ioc_type": self.ioc_type,
            "malicious": self.malicious,
            "confidence": self.confidence,
            "sources": self.sources,
            "tags": self.tags,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "geo": self.geo,
        }


# ── CISA KEV Feed ───────────────────────────────────────────────────

class CISAKEVFeed:
    """CISA Known Exploited Vulnerabilities catalog — no API key needed.

    Source: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
    Updated roughly daily. Contains CVE IDs that are actively exploited in the wild.
    """

    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self):
        self._cache: dict[str, dict] = {}  # cve_id → entry
        self.last_refreshed: Optional[datetime] = None
        self.count: int = 0

    async def refresh(self) -> int:
        try:
            resp = await asyncio.to_thread(
                requests.get, self.URL, timeout=30,
                headers={"User-Agent": "GuardNous/1.0 (threat-intel-feed)"},
            )
            resp.raise_for_status()
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            self._cache = {}
            for v in vulns:
                cve_id = v.get("cveID", "").upper()
                if cve_id:
                    self._cache[cve_id] = {
                        "cve_id": cve_id,
                        "vendor": v.get("vendorProject", ""),
                        "product": v.get("product", ""),
                        "vulnerability_name": v.get("vulnerabilityName", ""),
                        "date_added": v.get("dateAdded", ""),
                        "due_date": v.get("dueDate", ""),
                        "required_action": v.get("requiredAction", ""),
                        "known_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                    }
            self.count = len(self._cache)
            self.last_refreshed = datetime.now(timezone.utc)
            logger.info(f"CISA KEV feed refreshed: {self.count} CVEs")
            return self.count
        except Exception as e:
            logger.error(f"CISA KEV refresh failed: {e}")
            return 0

    def lookup(self, cve_id: str) -> Optional[dict]:
        return self._cache.get(cve_id.upper())

    def is_known_exploited(self, cve_id: str) -> bool:
        return cve_id.upper() in self._cache


# ── abuse.ch URLhaus Feed ───────────────────────────────────────────

class AbuseChURLhausFeed:
    """abuse.ch URLhaus — malicious URL and domain feed. No API key needed.

    Source: https://urlhaus-api.abuse.ch/v1/
    Contains active malware distribution URLs, domains, and IPs.
    """

    URLS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
    HOST_LOOKUP = "https://urlhaus-api.abuse.ch/v1/host/"

    def __init__(self):
        self._domains: set[str] = set()
        self._ips: set[str] = set()
        self._urls: dict[str, dict] = {}  # url → metadata
        self.last_refreshed: Optional[datetime] = None
        self.count: int = 0

    async def refresh(self) -> int:
        """Refresh the URLhaus cache.

        Note: Since Oct 2026, abuse.ch requires a free Auth-Key for API access.
        Set URLHAUS_AUTH_KEY env var to enable this feed.
        Register at https://auth.abuse.ch/
        """
        auth_key = os.environ.get("URLHAUS_AUTH_KEY", "")
        if not auth_key:
            logger.warning(
                "abuse.ch URLhaus: URLHAUS_AUTH_KEY not set. "
                "Register a free key at https://auth.abuse.ch/ and set the env var."
            )
            self.last_refreshed = datetime.now(timezone.utc)
            return 0
        try:
            resp = await asyncio.to_thread(
                requests.get, self.URLS_RECENT, timeout=30,
                headers={
                    "User-Agent": "GuardNous/1.0 (threat-intel-feed)",
                    "Auth-Key": auth_key,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if "error" in data:
                logger.error(f"abuse.ch URLhaus API error: {data['error']}")
                return 0
            urls = data.get("urls", [])
            self._domains.clear()
            self._ips.clear()
            self._urls.clear()
            for entry in urls:
                url = entry.get("url", "")
                host = entry.get("host", "")
                if host:
                    try:
                        ipaddress.ip_address(host)
                        self._ips.add(host)
                    except ValueError:
                        self._domains.add(host.lower())
                if url:
                    self._urls[url] = {
                        "threat": entry.get("threat", ""),
                        "tags": entry.get("tags") or [],
                        "status": entry.get("url_status", ""),
                        "date_added": entry.get("dateadded", ""),
                    }
            self.count = len(self._urls)
            self.last_refreshed = datetime.now(timezone.utc)
            logger.info(f"abuse.ch URLhaus feed refreshed: {self.count} URLs, "
                        f"{len(self._domains)} domains, {len(self._ips)} IPs")
            return self.count
        except Exception as e:
            logger.error(f"abuse.ch URLhaus refresh failed: {e}")
            return 0

    def lookup_host(self, host: str) -> Optional[dict]:
        """Check if a host (IP or domain) appears in recent malware URLs."""
        host_lower = host.lower()
        if host_lower in self._domains:
            return {"source": "abuse.ch/URLhaus", "type": "domain", "malicious": True,
                    "reason": "Domain seen distributing malware"}
        if host in self._ips:
            return {"source": "abuse.ch/URLhaus", "type": "ip", "malicious": True,
                    "reason": "IP seen distributing malware"}
        return None

    async def lookup_host_live(self, host: str) -> Optional[dict]:
        """Real-time lookup against the URLhaus API (slower, more complete)."""
        auth_key = os.environ.get("URLHAUS_AUTH_KEY", "")
        headers = {"User-Agent": "GuardNous/1.0 (threat-intel-feed)"}
        if auth_key:
            headers["Auth-Key"] = auth_key
        try:
            resp = await asyncio.to_thread(
                requests.post, self.HOST_LOOKUP, data={"host": host}, timeout=10,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            status = data.get("query_status", "")
            if status == "no_results":
                return None
            url_count = data.get("urls_online", 0) or 0
            return {
                "source": "abuse.ch/URLhaus",
                "malicious": url_count > 0,
                "urls_online": url_count,
                "urls_total": data.get("url_count", 0),
                "blacklists": data.get("blacklists", {}),
                "tags": data.get("tags") or [],
            }
        except Exception as e:
            logger.warning(f"abuse.ch live lookup failed for {host}: {e}")
            return None


# ── abuse.ch ThreatFox Feed ────────────────────────────────────────

class AbuseChThreatFoxFeed:
    """abuse.ch ThreatFox — IOC feed (IPs, domains, hashes).

    Source: https://threatfox-api.abuse.ch/api/v1/
    Since Oct 2026 requires a free Auth-Key. Set THREATFOX_AUTH_KEY env var.
    """

    API_URL = "https://threatfox-api.abuse.ch/api/v1/"

    async def lookup_ioc(self, ioc_value: str, ioc_type: str = "") -> Optional[dict]:
        """Search ThreatFox for a specific IOC."""
        search_type = "search_ioc"
        if ioc_type == "hash":
            search_type = "search_hash"

        auth_key = os.environ.get("THREATFOX_AUTH_KEY", "")
        headers = {"User-Agent": "GuardNous/1.0 (threat-intel-feed)"}
        if auth_key:
            headers["Auth-Key"] = auth_key
        try:
            resp = await asyncio.to_thread(
                requests.post, self.API_URL,
                json={"query": search_type, "search_term": ioc_value},
                timeout=10,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("query_status") != "ok" or not data.get("data"):
                return None

            entries = data["data"]
            if not entries:
                return None

            first = entries[0]
            return {
                "source": "abuse.ch/ThreatFox",
                "malicious": True,
                "malware": first.get("malware_printable", ""),
                "malware_family": first.get("malware_malpedia", ""),
                "threat_type": first.get("threat_type", ""),
                "confidence": first.get("confidence_level", 0),
                "first_seen": first.get("first_seen", ""),
                "last_seen": first.get("last_seen", ""),
                "tags": first.get("tags") or [],
                "ioc_count": len(entries),
            }
        except Exception as e:
            logger.warning(f"ThreatFox lookup failed for {ioc_value}: {e}")
            return None


# ── Live DNS Probe ──────────────────────────────────────────────────

class DNSProbe:
    """Live DNS checks using system resolver — no external API needed."""

    @staticmethod
    async def check_domain(domain: str) -> dict:
        """Probe a domain for DNS health: resolution, MX, TXT (SPF/DMARC), CNAME."""
        import socket
        result: dict = {
            "domain": domain,
            "resolves": False,
            "addresses": [],
            "issues": [],
            "records": {},
        }

        # A/AAAA resolution
        try:
            addrs = await asyncio.to_thread(socket.getaddrinfo, domain, None)
            ips = list({a[4][0] for a in addrs})
            result["resolves"] = True
            result["addresses"] = ips[:10]
        except socket.gaierror:
            result["issues"].append("Domain does not resolve (NXDOMAIN or SERVFAIL)")
            return result

        # MX, TXT, CNAME via dnspython if available, else skip gracefully
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 5

            # MX
            try:
                mx = await asyncio.to_thread(resolver.resolve, domain, "MX")
                result["records"]["mx"] = [str(r.exchange).rstrip(".") for r in mx]
            except Exception:
                result["records"]["mx"] = []

            # TXT — look for SPF and DMARC
            try:
                txt = await asyncio.to_thread(resolver.resolve, domain, "TXT")
                txt_records = [str(r).strip('"') for r in txt]
                result["records"]["txt_count"] = len(txt_records)
                spf = [t for t in txt_records if t.startswith("v=spf1")]
                result["records"]["spf"] = spf[0] if spf else None
                if not spf:
                    result["issues"].append("No SPF record — email spoofing risk")
            except Exception:
                result["issues"].append("No TXT records found")

            # DMARC
            try:
                dmarc_domain = f"_dmarc.{domain}"
                dmarc = await asyncio.to_thread(resolver.resolve, dmarc_domain, "TXT")
                dmarc_records = [str(r).strip('"') for r in dmarc]
                dmarc_val = [d for d in dmarc_records if d.startswith("v=DMARC1")]
                result["records"]["dmarc"] = dmarc_val[0] if dmarc_val else None
                if not dmarc_val:
                    result["issues"].append("No DMARC record — email authentication gap")
            except Exception:
                result["issues"].append("No DMARC record — email authentication gap")

            # CNAME (dangling check)
            try:
                cname = await asyncio.to_thread(resolver.resolve, domain, "CNAME")
                cname_targets = [str(r.target).rstrip(".") for r in cname]
                result["records"]["cname"] = cname_targets
                # Check if CNAME target resolves (dangling detection)
                for target in cname_targets:
                    try:
                        await asyncio.to_thread(socket.getaddrinfo, target, None)
                    except socket.gaierror:
                        result["issues"].append(
                            f"Dangling CNAME: {domain} → {target} (target does not resolve) — subdomain takeover risk"
                        )
            except Exception:
                pass  # No CNAME is normal

        except ImportError:
            result["records"]["note"] = "Install dnspython for MX/TXT/CNAME checks"

        return result


# ── Live TLS Probe ──────────────────────────────────────────────────

class TLSProbe:
    """Live TLS certificate checks — connects to the host, reads the cert."""

    @staticmethod
    async def check_host(host: str, port: int = 443) -> dict:
        """Check TLS certificate validity, expiry, and configuration."""
        import ssl
        import socket

        result: dict = {
            "host": host,
            "port": port,
            "tls_connected": False,
            "issues": [],
            "certificate": {},
        }

        try:
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(socket.socket(), server_hostname=host)
            conn.settimeout(10)
            await asyncio.to_thread(conn.connect, (host, port))
            cert = conn.getpeercert()
            conn.close()

            result["tls_connected"] = True

            # Parse cert details
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            not_after = cert.get("notAfter", "")
            not_before = cert.get("notBefore", "")
            san = [entry[1] for entry in cert.get("subjectAltName", ())]

            result["certificate"] = {
                "subject": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName", ""),
                "not_before": not_before,
                "not_after": not_after,
                "san": san[:20],
                "serial": cert.get("serialNumber", ""),
            }

            # Expiry check
            if not_after:
                from email.utils import parsedate_to_datetime
                expiry = parsedate_to_datetime(not_after).replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_left = (expiry - now).days
                result["certificate"]["days_until_expiry"] = days_left

                if days_left < 0:
                    result["issues"].append(f"Certificate EXPIRED {abs(days_left)} days ago")
                elif days_left < 7:
                    result["issues"].append(f"Certificate expires in {days_left} days — URGENT renewal needed")
                elif days_left < 30:
                    result["issues"].append(f"Certificate expires in {days_left} days — renewal recommended")

            # CN vs SAN mismatch
            cn = subject.get("commonName", "")
            if cn and host not in san and f"*.{'.'.join(host.split('.')[1:])}" not in san:
                result["issues"].append(f"Host '{host}' not in SAN list — potential mismatch")

            # Self-signed check
            if subject == issuer:
                result["issues"].append("Self-signed certificate — not trusted by browsers")

        except ssl.SSLCertVerificationError as e:
            result["issues"].append(f"TLS verification failed: {e}")
        except ssl.SSLError as e:
            result["issues"].append(f"TLS error: {e}")
        except socket.timeout:
            result["issues"].append(f"Connection to {host}:{port} timed out")
        except OSError as e:
            result["issues"].append(f"Connection failed: {e}")

        return result

    @staticmethod
    async def check_protocols(host: str, port: int = 443) -> dict:
        """Check which TLS protocol versions are supported."""
        import ssl
        import socket

        protocols = {}
        for name, proto in [
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ]:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = proto
                ctx.maximum_version = proto
                conn = ctx.wrap_socket(socket.socket(), server_hostname=host)
                conn.settimeout(5)
                await asyncio.to_thread(conn.connect, (host, port))
                protocols[name] = "supported"
                conn.close()
            except Exception:
                protocols[name] = "not_supported"

        issues = []
        if protocols.get("TLSv1.0") == "supported":
            issues.append("TLSv1.0 is supported — deprecated and insecure, should be disabled")
        if protocols.get("TLSv1.1") == "supported":
            issues.append("TLSv1.1 is supported — deprecated, should be disabled")
        if protocols.get("TLSv1.2") != "supported" and protocols.get("TLSv1.3") != "supported":
            issues.append("Neither TLSv1.2 nor TLSv1.3 is supported — critical security gap")

        return {"host": host, "port": port, "protocols": protocols, "issues": issues}
