from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import AppSetting, Brand, Certificate, DataOrigin, Domain, DomainStatus
from app.services.ct_sources import CtRecord
from app.services.scoring import DEFAULT_WEIGHTS, BrandRule, score_domain


def load_rules(db: Session, only_brand_ids: list[int] | None = None) -> list[BrandRule]:
    q = select(Brand).options(selectinload(Brand.official_domains))
    rules = []
    for b in db.scalars(q):
        if not b.enabled:
            continue
        if only_brand_ids and b.id not in only_brand_ids:
            # vẫn giữ tên miền chính thức của mọi thương hiệu cho danh sách trắng
            rules.append(BrandRule(None, b.slug, b.name, b.category, [], [d.domain for d in b.official_domains]))
            continue
        rules.append(BrandRule(b.id, b.slug, b.name, b.category, list(b.keywords or []), [d.domain for d in b.official_domains]))
    return rules


def get_setting(db: Session, key: str, default: dict) -> dict:
    row = db.get(AppSetting, key)
    return {**default, **(row.value if row else {})}


def lookalike_weights(db: Session) -> dict:
    return get_setting(db, "lookalike_weights", DEFAULT_WEIGHTS)


def upsert_scored_domain(db: Session, rec: CtRecord, rules: list[BrandRule], weights: dict, threshold: float,
                         origin: DataOrigin = DataOrigin.LIVE, keep_below: bool = False) -> tuple[Domain | None, dict]:
    """Chấm điểm và lưu. Trả (domain|None, scoring dict). Tên miền không khớp thương hiệu nào thì không lưu
    (trừ keep_below=True), để DB không phình bởi hàng triệu chứng chỉ không liên quan."""
    res = score_domain(rec.domain, rules, weights)
    scoring = res.to_dict()
    if res.whitelisted:
        return None, scoring
    if res.suspected_brand_id is None and not keep_below:
        return None, scoring

    dom = db.scalar(select(Domain).where(Domain.name == res.domain))
    status = DomainStatus.CANDIDATE if res.lookalike_score >= threshold else DomainStatus.BELOW_THRESHOLD
    if dom is None:
        dom = Domain(name=res.domain, unicode_name=res.unicode_domain if res.unicode_domain != res.domain else None,
                     source=rec.source, first_seen=rec.observed_at, cert_not_before=rec.not_before,
                     suspected_brand_id=res.suspected_brand_id, lookalike_score=res.lookalike_score,
                     scoring=scoring, status=status, data_origin=origin)
        db.add(dom)
        db.flush()
    else:
        dom.lookalike_score = res.lookalike_score
        dom.scoring = scoring
        dom.suspected_brand_id = res.suspected_brand_id
        if rec.not_before and (dom.cert_not_before is None or rec.not_before < dom.cert_not_before):
            dom.cert_not_before = rec.not_before
        if dom.status in (DomainStatus.NEW, DomainStatus.BELOW_THRESHOLD):
            dom.status = status

    if rec.issuer or rec.crtsh_id or rec.san_domains:
        exists = None
        if rec.crtsh_id:
            exists = db.scalar(select(Certificate).where(Certificate.crtsh_id == rec.crtsh_id, Certificate.domain_id == dom.id))
        if not exists:
            db.add(Certificate(domain_id=dom.id, source=rec.source, crtsh_id=rec.crtsh_id, issuer=rec.issuer,
                               common_name=rec.common_name, san_domains=rec.san_domains, not_before=rec.not_before,
                               not_after=rec.not_after, observed_at=rec.observed_at or datetime.now(timezone.utc)))
    return dom, scoring
