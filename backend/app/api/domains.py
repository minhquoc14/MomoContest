"""API quản lý tên miền nghi vấn, chấm điểm nhanh Tầng 2 và xem bằng chứng Tầng 3–4."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.db import get_db
from app.core.netguard import defang
from app.core.security import analyst_or_admin, audit, current_user
from app.models import (
    Apk, DataOrigin, Domain, DomainStatus, SiteStatus, Snapshot, User, Verdict, WebsiteAnalysis,
)
from app.services.brand_seed import BRANDS
from app.services.domain_store import load_rules, lookalike_weights
from app.services.scoring import BrandRule, DEFAULT_WEIGHTS, score_domain

router = APIRouter(prefix="/domains", tags=["domains"])


class ScorePreviewRequest(BaseModel):
    domain: str


class DomainStatusUpdate(BaseModel):
    status: DomainStatus
    note: str | None = None


def _domain_summary(d: Domain) -> dict:
    return {
        "id": d.id,
        "name": d.name,
        "defanged": defang(d.name),
        "unicode_name": d.unicode_name,
        "source": d.source,
        "first_seen": d.first_seen,
        "cert_not_before": d.cert_not_before,
        "suspected_brand_id": d.suspected_brand_id,
        "suspected_brand": d.suspected_brand.name if d.suspected_brand else None,
        "lookalike_score": d.lookalike_score,
        "risk_score": d.risk_score,
        "risk_level": d.risk_level.value if d.risk_level else None,
        "status": d.status.value,
        "site_status": d.site_status.value,
        "verdict": d.verdict.value if d.verdict else None,
        "data_origin": d.data_origin.value,
    }


@router.get("")
def list_domains(
    status_filter: DomainStatus | None = Query(default=None, alias="status"),
    site_status: SiteStatus | None = None,
    verdict: Verdict | None = None,
    brand_id: int | None = None,
    origin: DataOrigin | None = None,
    min_score: float | None = Query(default=None, ge=0.0, le=1.0),
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    stmt = select(Domain).options(selectinload(Domain.suspected_brand))
    count_stmt = select(func.count(Domain.id))

    filters = []
    if status_filter is not None:
        filters.append(Domain.status == status_filter)
    if site_status is not None:
        filters.append(Domain.site_status == site_status)
    if verdict is not None:
        filters.append(Domain.verdict == verdict)
    if brand_id is not None:
        filters.append(Domain.suspected_brand_id == brand_id)
    if origin is not None:
        filters.append(Domain.data_origin == origin)
    if min_score is not None:
        filters.append(Domain.lookalike_score >= min_score)
    if q:
        filters.append(Domain.name.ilike(f"%{q.strip()}%"))

    for f in filters:
        stmt = stmt.where(f)
        count_stmt = count_stmt.where(f)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Domain.risk_score.desc().nullslast(), Domain.lookalike_score.desc(), Domain.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {"items": [_domain_summary(d) for d in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/{domain_id}")
def get_domain(
    domain_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    d = db.scalar(select(Domain).options(selectinload(Domain.suspected_brand)).where(Domain.id == domain_id))
    if not d:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tên miền")

    snap = db.scalar(
        select(Snapshot).where(Snapshot.domain_id == d.id).order_by(Snapshot.collected_at.desc()).limit(1)
    )
    analysis = db.scalar(
        select(WebsiteAnalysis).where(WebsiteAnalysis.domain_id == d.id).order_by(WebsiteAnalysis.analyzed_at.desc()).limit(1)
    )
    apks = list(db.scalars(select(Apk).where(Apk.first_seen_domain_id == d.id).order_by(Apk.id.desc())))

    return {
        **_domain_summary(d),
        "scoring": d.scoring or {},
        "latest_snapshot": {
            "id": snap.id,
            "collected_at": snap.collected_at,
            "url": snap.url,
            "final_url": snap.final_url,
            "http_status": snap.http_status,
            "title": snap.title,
            "site_status": snap.site_status.value,
            "screenshot_path": snap.screenshot_path,
            "favicon_hash": snap.favicon_hash,
            "html_sha256": snap.html_sha256,
            "apk_links": snap.apk_links or [],
            "infra": snap.infra or {},
            "error": snap.error,
        } if snap else None,
        "latest_analysis": {
            "id": analysis.id,
            "provider": analysis.provider,
            "model": analysis.model,
            "validated_output": analysis.validated_output or {},
            "dropped_indicators": analysis.dropped_indicators or [],
            "risk_score": analysis.risk_score,
            "risk_breakdown": analysis.risk_breakdown or {},
            "verdict": analysis.verdict.value,
            "confidence": analysis.confidence,
            "latency_ms": analysis.latency_ms,
            "cost_usd": analysis.cost_usd,
            "analyzed_at": analysis.analyzed_at,
        } if analysis else None,
        "apks": [
            {
                "id": a.id,
                "sha256": a.sha256,
                "package_name": a.package_name,
                "app_name": a.app_name,
                "severity": a.severity.value if a.severity else None,
                "analysis_status": a.analysis_status,
            }
            for a in apks
        ],
    }


@router.post("/score")
def preview_score(
    payload: ScorePreviewRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    """Chấm điểm lookalike Tầng 2 tức thì (không ghi DB) để giám khảo / analyst kiểm thử."""
    rules = load_rules(db)
    if not rules:
        rules = [
            BrandRule(None, b["slug"], b["name"], b["category"], list(b["keywords"]), list(b["domains"]))
            for b in BRANDS
        ]
        weights = DEFAULT_WEIGHTS
    else:
        weights = lookalike_weights(db)
    res = score_domain(payload.domain, rules, weights)
    return {"defanged": defang(res.domain), **res.to_dict()}


@router.post("/{domain_id}/status")
def update_domain_status(
    domain_id: int,
    payload: DomainStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    d = db.get(Domain, domain_id)
    if not d:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tên miền")
    old_status = d.status.value
    d.status = payload.status
    ip = request.client.host if request.client else None
    audit(
        db, user, action="domain.status_update", entity_type="domain", entity_id=d.id,
        detail={"from": old_status, "to": payload.status.value, "note": payload.note}, ip=ip,
    )
    db.commit()
    return {"id": d.id, "name": d.name, "status": d.status.value}
