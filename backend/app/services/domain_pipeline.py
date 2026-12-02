"""Điều phối Tầng 3 (Thu thập trang an toàn) + Tầng 4 (AI đánh giá & kiểm chứng bằng chứng) cho một Domain."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy.orm import Session

from app.ai.provider import AIUnavailable
from app.ai.website import analyze_website, compute_risk, final_verdict, risk_level
from app.models import (
    Domain, DomainStatus, RiskLevel, SiteStatus, Snapshot, Verdict, WebsiteAnalysis,
)
from app.services.collector import (
    CollectResult, collect_infra, collect_site, is_parked, phash_similarity, save_evidence,
)
from app.services.domain_store import get_setting

log = logging.getLogger(__name__)

DEFAULT_RISK_WEIGHTS = {"lookalike": 0.25, "visual": 0.20, "vlm": 0.45, "apk": 0.10}


async def collect_and_analyze_domain(
    db: Session,
    domain: Domain,
    *,
    profile: str = "android",
    run_ai: bool = True,
    collector_fn: Callable = collect_site,
    infra_fn: Callable = collect_infra,
    ai_fn: Callable = analyze_website,
) -> dict:
    """Chạy Tầng 3 (+ Tầng 4 nếu trang ACTIVE và run_ai=True), lưu Snapshot & WebsiteAnalysis vào DB."""
    prof = profile if profile in ("android", "desktop") else "android"
    res: CollectResult = await collector_fn(domain.name, prof)
    infra: dict = await asyncio.to_thread(infra_fn, domain.name)

    site_status_str = res.site_status or "UNKNOWN"
    if site_status_str == "ACTIVE" and is_parked(res.title, res.text, infra):
        site_status_str = "PARKED"
    try:
        site_status = SiteStatus(site_status_str)
    except ValueError:
        site_status = SiteStatus.UNKNOWN

    saved = save_evidence(domain.id, res) if (res.screenshot_png or res.html) else {}

    snap = Snapshot(
        domain_id=domain.id,
        collected_at=res.collected_at or datetime.now(timezone.utc),
        user_agent_profile=prof,
        url=res.url,
        final_url=res.final_url,
        http_status=res.http_status,
        title=res.title,
        site_status=site_status,
        screenshot_path=saved.get("screenshot_path"),
        html_path=saved.get("html_path"),
        html_sha256=saved.get("html_sha256"),
        html_simhash=saved.get("html_simhash"),
        favicon_hash=res.favicon_hash,
        screenshot_phash=saved.get("screenshot_phash"),
        text_excerpt=(res.text or "")[:4000] if res.text else None,
        redirect_chain=res.redirect_chain or [],
        apk_links=res.apk_links or [],
        infra=infra or {},
        error=res.error,
    )
    db.add(snap)
    db.flush()

    domain.site_status = site_status
    if domain.status in (DomainStatus.NEW, DomainStatus.BELOW_THRESHOLD, DomainStatus.CANDIDATE):
        domain.status = DomainStatus.COLLECTED

    ai_note: str | None = None
    analysis_id: int | None = None

    if site_status == SiteStatus.ACTIVE and run_ai:
        brand = domain.suspected_brand
        brand_name = brand.name if brand else None
        official_domains = [d.domain for d in brand.official_domains] if brand else []
        visual_code = None
        if brand and brand.reference_favicon_hash and snap.screenshot_phash:
            visual_code = phash_similarity(snap.screenshot_phash, brand.reference_favicon_hash)

        try:
            out, meta = await asyncio.to_thread(
                ai_fn,
                domain=domain.name,
                brand_name=brand_name,
                official_domains=official_domains,
                scoring=domain.scoring or {},
                title=res.title or "",
                text=res.text or "",
                html=res.html or "",
                final_url=res.final_url,
                redirect_chain=res.redirect_chain or [],
                apk_links=res.apk_links or [],
                infra=infra or {},
                screenshot_png=res.screenshot_png,
                reference_png=None,
            )
            weights = get_setting(db, "risk_weights", DEFAULT_RISK_WEIGHTS)
            validated = out["validated"]
            kept = validated.get("phishing_indicators") or []
            r_score, r_breakdown = compute_risk(
                domain.lookalike_score,
                visual_code,
                validated,
                kept,
                bool(res.apk_links),
                weights,
            )
            v_str = final_verdict(validated, r_score, kept)
            rl_str = risk_level(r_score)

            wa = WebsiteAnalysis(
                snapshot_id=snap.id,
                domain_id=domain.id,
                provider=getattr(meta, "provider", "unknown"),
                model=getattr(meta, "model", "unknown"),
                raw_output=out.get("raw") or {},
                validated_output=validated,
                dropped_indicators=out.get("dropped") or [],
                visual_similarity_code=visual_code,
                risk_score=r_score,
                risk_breakdown=r_breakdown,
                verdict=Verdict(v_str),
                confidence=validated.get("confidence"),
                latency_ms=getattr(meta, "latency_ms", None),
                cost_usd=getattr(meta, "cost_usd", None),
            )
            db.add(wa)
            db.flush()
            analysis_id = wa.id

            domain.risk_score = r_score
            domain.risk_level = RiskLevel(rl_str)
            domain.verdict = Verdict(v_str)
            domain.status = DomainStatus.ANALYZED
        except AIUnavailable as exc:
            ai_note = f"Đã thu thập xong Tầng 3; bỏ qua AI Tầng 4 ({exc})."
        except Exception as exc:
            log.warning("Lỗi AI Tầng 4 cho %s: %s", domain.name, exc)
            ai_note = f"Đã thu thập xong Tầng 3; AI Tầng 4 lỗi ({type(exc).__name__})."
    elif site_status != SiteStatus.ACTIVE:
        ai_note = f"Trang ở trạng thái {site_status.value} ({res.error or 'không phản hồi nội dung hoạt động'}), không gọi AI Tầng 4."

    db.flush()
    return {
        "snapshot_id": snap.id,
        "analysis_id": analysis_id,
        "site_status": site_status.value,
        "verdict": domain.verdict.value if domain.verdict else None,
        "risk_score": domain.risk_score,
        "apk_links_found": len(res.apk_links or []),
        "ai_note": ai_note,
    }
