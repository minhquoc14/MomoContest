"""API tổng quan (Dashboard) và danh mục thương hiệu bảo vệ."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.ai.provider import ai_status
from app.core.db import get_db
from app.core.security import current_user
from app.models import (
    Apk, AppSetting, Brand, Campaign, Case, CaseStatus, DataOrigin, Domain, User,
)

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard/overview")
def overview(
    origin: DataOrigin | None = None,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    dom_q = select(Domain.status, func.count(Domain.id)).group_by(Domain.status)
    verdict_q = select(Domain.verdict, func.count(Domain.id)).group_by(Domain.verdict)
    apk_q = select(Apk.severity, func.count(Apk.id)).group_by(Apk.severity)
    camp_q = select(func.count(Campaign.id))
    pending_case_q = select(func.count(Case.id)).where(Case.status == CaseStatus.PENDING)

    if origin is not None:
        dom_q = dom_q.where(Domain.data_origin == origin)
        verdict_q = verdict_q.where(Domain.data_origin == origin)
        apk_q = apk_q.where(Apk.data_origin == origin)
        camp_q = camp_q.where(Campaign.data_origin == origin)
        pending_case_q = pending_case_q.where(Case.data_origin == origin)

    domains_by_status = {st.value: cnt for st, cnt in db.execute(dom_q).all() if st is not None}
    domains_by_verdict = {(v.value if v else "UNANALYZED"): cnt for v, cnt in db.execute(verdict_q).all()}
    apks_by_severity = {(s.value if s else "UNKNOWN"): cnt for s, cnt in db.execute(apk_q).all()}

    today_key = f"ct_stats:{datetime.now(timezone.utc).strftime('%Y-%m-%d')}"
    ct_today = db.get(AppSetting, today_key)
    ct_hb = db.get(AppSetting, "ct_listener_heartbeat")

    return {
        "totals": {
            "domains": sum(domains_by_status.values()),
            "apks": sum(apks_by_severity.values()),
            "campaigns": db.scalar(camp_q) or 0,
            "pending_cases": db.scalar(pending_case_q) or 0,
        },
        "domains_by_status": domains_by_status,
        "domains_by_verdict": domains_by_verdict,
        "apks_by_severity": apks_by_severity,
        "ct_listener": {
            "heartbeat": ct_hb.value if ct_hb else None,
            "today": ct_today.value if ct_today else None,
        },
        "ai": ai_status(),
    }


@router.get("/brands")
def list_brands(
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    q = select(Brand).options(selectinload(Brand.official_domains), selectinload(Brand.official_apps)).order_by(Brand.name)
    items = []
    for b in db.scalars(q):
        items.append({
            "id": b.id,
            "slug": b.slug,
            "name": b.name,
            "category": b.category,
            "primary_color": b.primary_color,
            "keywords": b.keywords or [],
            "enabled": b.enabled,
            "official_domains": [
                {"domain": d.domain, "verified": d.verified} for d in b.official_domains
            ],
            "official_apps": [
                {"package_name": a.package_name, "app_name": a.app_name, "verified": a.verified}
                for a in b.official_apps
            ],
        })
    return {"items": items, "total": len(items)}
