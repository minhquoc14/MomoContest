"""Chấm điểm lại toàn bộ tên miền đã lưu sau khi luật/trọng số thay đổi.
Tên miền thu từ CT mà không còn khớp thương hiệu nào (và chưa từng được phân tích) sẽ bị xoá."""
from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import session_scope
from app.models import Domain, DomainStatus
from app.services.domain_store import load_rules, lookalike_weights
from app.services.scoring import score_domain


def main():
    th = get_settings().lookalike_threshold
    removed = updated = 0
    with session_scope() as db:
        rules, w = load_rules(db), lookalike_weights(db)
        for d in db.scalars(select(Domain)):
            r = score_domain(d.name, rules, w)
            untouched = d.status in (DomainStatus.NEW, DomainStatus.BELOW_THRESHOLD, DomainStatus.CANDIDATE)
            if (r.whitelisted or r.suspected_brand_id is None) and untouched and d.source in ("certstream", "crtsh"):
                db.delete(d)
                removed += 1
                continue
            d.lookalike_score, d.scoring, d.suspected_brand_id = r.lookalike_score, r.to_dict(), r.suspected_brand_id
            if untouched:
                d.status = DomainStatus.CANDIDATE if r.lookalike_score >= th else DomainStatus.BELOW_THRESHOLD
            updated += 1
    print(f"Cập nhật {updated}, xoá {removed}")


if __name__ == "__main__":
    main()
