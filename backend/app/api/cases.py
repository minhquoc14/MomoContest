"""API Tầng 8 (Human-in-the-loop): quản lý vụ việc (Cases), duyệt/từ chối và sinh dự thảo báo cáo gỡ bỏ."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.netguard import defang
from app.core.security import analyst_or_admin, audit, current_user
from app.models import (
    Apk, Campaign, Case, CaseEvidence, CaseStatus, DataOrigin, Domain, Report, User,
)

router = APIRouter(prefix="/cases", tags=["cases"])

ALLOWED_REPORT_KINDS = {
    "technical", "executive", "tinnhiemmang", "registrar", "hosting", "cloudflare", "gsb", "bank_ioc",
}


class CaseCreateRequest(BaseModel):
    title: str
    domain_id: int | None = None
    apk_id: int | None = None
    campaign_id: int | None = None
    priority_score: float = 0.5
    origin: DataOrigin = DataOrigin.LIVE


class CaseDecisionRequest(BaseModel):
    status: CaseStatus
    reviewer_notes: str | None = None


class ReportGenerateRequest(BaseModel):
    kind: str = "tinnhiemmang"


def _case_summary(c: Case) -> dict:
    return {
        "id": c.id,
        "title": c.title,
        "status": c.status.value,
        "priority_score": c.priority_score,
        "domain_id": c.domain_id,
        "apk_id": c.apk_id,
        "campaign_id": c.campaign_id,
        "reviewer_id": c.reviewer_id,
        "reviewer_notes": c.reviewer_notes,
        "detected_at": c.detected_at,
        "reviewed_at": c.reviewed_at,
        "submitted_at": c.submitted_at,
        "takedown_verified_at": c.takedown_verified_at,
        "data_origin": c.data_origin.value,
    }


@router.get("")
def list_cases(
    status_filter: CaseStatus | None = Query(default=None, alias="status"),
    origin: DataOrigin | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    stmt = select(Case)
    count_stmt = select(func.count(Case.id))
    if status_filter is not None:
        stmt = stmt.where(Case.status == status_filter)
        count_stmt = count_stmt.where(Case.status == status_filter)
    if origin is not None:
        stmt = stmt.where(Case.data_origin == origin)
        count_stmt = count_stmt.where(Case.data_origin == origin)
    total = db.scalar(count_stmt) or 0
    rows = db.scalars(stmt.order_by(Case.priority_score.desc(), Case.id.desc()).limit(limit).offset(offset))
    return {"items": [_case_summary(c) for c in rows], "total": total, "limit": limit, "offset": offset}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    c = Case(
        title=payload.title.strip(),
        status=CaseStatus.PENDING,
        priority_score=payload.priority_score,
        domain_id=payload.domain_id,
        apk_id=payload.apk_id,
        campaign_id=payload.campaign_id,
        assignee_id=user.id,
        detected_at=datetime.now(timezone.utc),
        data_origin=payload.origin,
    )
    db.add(c)
    db.flush()
    ip = request.client.host if request.client else None
    audit(db, user, action="case.create", entity_type="case", entity_id=c.id, detail={"title": c.title}, ip=ip)
    db.commit()
    return _case_summary(c)


@router.get("/{case_id}")
def get_case(
    case_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    c = db.get(Case, case_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy vụ việc")
    ev = list(db.scalars(select(CaseEvidence).where(CaseEvidence.case_id == c.id).order_by(CaseEvidence.id)))
    reps = list(db.scalars(select(Report).where(Report.case_id == c.id).order_by(Report.id.desc())))
    return {
        **_case_summary(c),
        "actions": c.actions or [],
        "evidence": [
            {"id": e.id, "kind": e.kind, "ref_id": e.ref_id, "summary": e.summary, "data": e.data or {}}
            for e in ev
        ],
        "reports": [
            {
                "id": r.id, "kind": r.kind, "title": r.title, "content_md": r.content_md,
                "generated_by": r.generated_by, "approved": r.approved, "created_at": r.created_at,
            }
            for r in reps
        ],
    }


@router.post("/{case_id}/decision")
def decide_case(
    case_id: int,
    payload: CaseDecisionRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Con người phê duyệt / từ chối / đánh dấu đã gửi yêu cầu gỡ bỏ (không bao giờ tự động gửi)."""
    c = db.get(Case, case_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy vụ việc")
    now = datetime.now(timezone.utc)
    old_status = c.status.value
    c.status = payload.status
    c.reviewer_id = user.id
    if payload.reviewer_notes is not None:
        c.reviewer_notes = payload.reviewer_notes
    if payload.status in (CaseStatus.APPROVED, CaseStatus.REJECTED):
        c.reviewed_at = now
    elif payload.status == CaseStatus.SUBMITTED:
        c.submitted_at = now
    elif payload.status == CaseStatus.RESOLVED:
        c.takedown_verified_at = now

    actions = list(c.actions or [])
    actions.append({
        "ts": now.isoformat(),
        "user": user.username,
        "from": old_status,
        "to": payload.status.value,
        "notes": payload.reviewer_notes,
    })
    c.actions = actions

    ip = request.client.host if request.client else None
    audit(db, user, action="case.decision", entity_type="case", entity_id=c.id,
          detail={"from": old_status, "to": payload.status.value}, ip=ip)
    db.commit()
    return _case_summary(c)


@router.post("/{case_id}/reports", status_code=status.HTTP_201_CREATED)
def generate_case_report(
    case_id: int,
    payload: ReportGenerateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Sinh dự thảo báo cáo gỡ bỏ / IOC dạng Markdown từ bằng chứng đã xác minh (approved=False, chờ người duyệt)."""
    if payload.kind not in ALLOWED_REPORT_KINDS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Loại báo cáo không hợp lệ: {payload.kind}")
    c = db.get(Case, case_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy vụ việc")

    dom = db.get(Domain, c.domain_id) if c.domain_id else None
    apk = db.get(Apk, c.apk_id) if c.apk_id else None
    camp = db.get(Campaign, c.campaign_id) if c.campaign_id else None

    lines = [
        f"# Dự thảo báo cáo ({payload.kind}) – Vụ việc #{c.id}",
        f"- **Tiêu đề:** {c.title}",
        f"- **Trạng thái duyệt:** {c.status.value} *(Cần chuyên viên kiểm tra trước khi gửi ra ngoài)*",
    ]
    if dom:
        lines.append(f"- **Tên miền (đã defang):** `{defang(dom.name)}` (điểm lookalike: {dom.lookalike_score:.2f}, kết luận: {dom.verdict.value if dom.verdict else 'chưa có'})")
    if apk:
        lines.append(f"- **Tệp APK:** `{apk.package_name or 'không rõ'}` | SHA-256: `{apk.sha256}` | mức độ: **{apk.severity.value if apk.severity else 'UNKNOWN'}**")
        rep_summary = ((apk.verdict or {}).get("report") or {}).get("plain_vietnamese")
        if rep_summary:
            lines.append(f"- **Tóm tắt hành vi đã xác minh:** {rep_summary}")
    if camp:
        lines.append(f"- **Chiến dịch liên quan:** {camp.name} ({(camp.stats or {}).get('domain_count', 0)} tên miền)")

    content_md = "\n".join(lines) + "\n"
    report = Report(
        case_id=c.id,
        campaign_id=c.campaign_id,
        kind=payload.kind,
        title=f"[{payload.kind}] {c.title}",
        content_md=content_md,
        generated_by="template",
        approved=False,
        created_by_id=user.id,
    )
    db.add(report)
    db.flush()
    ip = request.client.host if request.client else None
    audit(db, user, action="case.report_generate", entity_type="report", entity_id=report.id,
          detail={"case_id": c.id, "kind": payload.kind}, ip=ip)
    db.commit()
    return {
        "id": report.id,
        "case_id": report.case_id,
        "kind": report.kind,
        "title": report.title,
        "content_md": report.content_md,
        "approved": report.approved,
    }
