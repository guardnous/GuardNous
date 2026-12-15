"""Threat Intelligence API — feed status, IOC enrichment, DNS/TLS probes."""
from __future__ import annotations

from fastapi import APIRouter, Query

from app.services.threat_intel import service as ti

router = APIRouter()


@router.get("/status")
async def feed_status():
    """Return health and freshness of all threat intel feeds."""
    return await ti.status()


@router.post("/enrich")
async def enrich_ioc(ioc_value: str, ioc_type: str = ""):
    """Enrich an IOC against all connected threat feeds."""
    return await ti.enrich_ioc(ioc_value, ioc_type or None)


@router.get("/reputation")
async def check_reputation(target: str = Query(..., description="IP or domain")):
    """Check IP/domain reputation."""
    return await ti.check_reputation(target)


@router.get("/dns/{domain}")
async def probe_dns(domain: str):
    """Live DNS probe for a domain."""
    return await ti.probe_dns(domain)


@router.get("/tls/{hostname}")
async def probe_tls(hostname: str, port: int = 443):
    """Live TLS probe for a hostname."""
    return await ti.probe_tls(hostname, port)


@router.post("/refresh")
async def refresh_feeds():
    """Manually trigger a threat feed refresh."""
    return await ti.refresh_feeds()
