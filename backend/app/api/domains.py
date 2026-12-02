"""API quản lý tên miền nghi vấn, chấm điểm nhanh Tầng 2 và thu thập/đánh giá trực tiếp Tầng 3–4."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.core.db import get_db
from app.core.netguard import defang
from app.core.security import analyst_or_admin, audit, current_user
from app.models import (
    Apk, Brand, DataOrigin, Domain, DomainStatus, SiteStatus, Snapshot, User, Verdict, WebsiteAnalysis,
)
from app.services.brand_seed import BRANDS
from app.services.ct_sources import CtRecord
from app.services.domain_store import load_rules, lookalike_weights, upsert_scored_domain
from app.services.scoring import BrandRule, DEFAULT_WEIGHTS, score_domain

router = APIRouter(prefix="/domains", tags=["domains"])


class ScorePreviewRequest(BaseModel):
    domain: str


class ManualDomainRequest(BaseModel):
    domain: str
    origin: DataOrigin = DataOrigin.LIVE


class CollectAnalyzeRequest(BaseModel):
    profile: str = "android"  # android | desktop
    run_ai: bool = True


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


def _domain_detail_payload(db: Session, d: Domain) -> dict:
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
            "has_screenshot": bool(snap.screenshot_path),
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
    return _domain_detail_payload(db, d)


@router.get("/{domain_id}/screenshot")
def get_domain_screenshot(
    domain_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    """Phục vụ ảnh chụp màn hình mới nhất của tên miền (hỗ trợ ?token=... cho thẻ <img>)."""
    snap = db.scalar(
        select(Snapshot)
        .where(Snapshot.domain_id == domain_id, Snapshot.screenshot_path.is_not(None))
        .order_by(Snapshot.collected_at.desc())
        .limit(1)
    )
    if not snap or not snap.screenshot_path:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Chưa có ảnh chụp màn hình cho tên miền này")
    evidence_dir = get_settings().evidence_dir.resolve()
    full = (evidence_dir / snap.screenshot_path).resolve()
    if not str(full).startswith(str(evidence_dir)) or not full.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tệp ảnh bằng chứng trên đĩa")
    return FileResponse(full, media_type="image/png")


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


@router.post("/manual", status_code=status.HTTP_201_CREATED)
def add_manual_domain(
    payload: ManualDomainRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Thêm thủ công một tên miền vào kho theo dõi và chấm điểm Tầng 2 ngay."""
    raw = payload.domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not raw or "." not in raw:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Tên miền không hợp lệ (ví dụ: vssid-capnhat.cc)")
    rules = load_rules(db)
    weights = lookalike_weights(db) if rules else DEFAULT_WEIGHTS
    rec = CtRecord(domain=raw, source="manual", observed_at=datetime.now(timezone.utc))
    dom, scoring = upsert_scored_domain(
        db, rec, rules, weights, get_settings().lookalike_threshold,
        origin=payload.origin, keep_below=True,
    )
    if dom is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Tên miền '{raw}' thuộc danh sách chính chủ (whitelist), không thêm làm nghi vấn.")
    ip = request.client.host if request.client else None
    audit(db, user, action="domain.manual_add", entity_type="domain", entity_id=dom.id,
          detail={"domain": dom.name, "score": scoring.get("lookalike_score")}, ip=ip)
    db.commit()
    dom = db.scalar(select(Domain).options(selectinload(Domain.suspected_brand)).where(Domain.id == dom.id))
    return _domain_detail_payload(db, dom)


@router.post("/{domain_id}/collect-analyze")
async def collect_analyze_domain(
    domain_id: int,
    payload: CollectAnalyzeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Chạy trực tiếp Tầng 3 (Playwright + netguard SSRF + DNS/RDAP) và Tầng 4 (AI + kiểm chứng bằng chứng)."""
    d = db.scalar(
        select(Domain)
        .options(selectinload(Domain.suspected_brand).selectinload(Brand.official_domains))
        .where(Domain.id == domain_id)
    )
    if not d:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tên miền")

    from app.services.domain_pipeline import collect_and_analyze_domain

    summary = await collect_and_analyze_domain(
        db, d, profile=payload.profile, run_ai=payload.run_ai,
    )
    ip = request.client.host if request.client else None
    audit(db, user, action="domain.collect_analyze", entity_type="domain", entity_id=d.id,
          detail=summary, ip=ip)
    db.commit()
    d = db.scalar(select(Domain).options(selectinload(Domain.suspected_brand)).where(Domain.id == domain_id))
    return {"scan": summary, "domain": _domain_detail_payload(db, d)}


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
