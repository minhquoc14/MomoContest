"""TẦNG 1 – Nguồn tên miền mới.

1. Luồng CT trực tiếp (certstream-server-go tự vận hành, đọc thẳng các nhật ký CT) → app/workers/ct_listener.py
2. crt.sh JSON (tra ngược tối đa 30 ngày) – thường chậm/502, nên có retry + báo lỗi trung thực.
3. Import danh sách NRD từ file (newly registered domains) – không có .vn.

Lưu ý trung thực: CT chỉ thấy tên miền KHI có chứng chỉ được cấp, không phải lúc đăng ký. Hệ thống lưu riêng
cert_not_before (thời điểm chứng chỉ bắt đầu hiệu lực) và first_seen (thời điểm NỀN TẢNG quan sát được).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx

from app.core.config import get_settings

CRTSH_URL = "https://crt.sh/"
UA = "SanTanNguon-ThreatIntel/1.0 (research; contact via project README)"


@dataclass
class CtRecord:
    domain: str
    source: str
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    san_domains: list[str] = field(default_factory=list)
    crtsh_id: int | None = None
    common_name: str | None = None
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class CtSourceError(Exception):
    pass


def _parse_dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def query_crtsh(keyword: str, lookback_days: int = 30, on_retry=None) -> list[CtRecord]:
    """Tra crt.sh với mẫu %keyword%. Ném CtSourceError nếu crt.sh không phản hồi sau các lần thử."""
    s = get_settings()
    params = {"q": f"%{keyword}%", "output": "json", "exclude": "expired", "deduplicate": "Y"}
    last_err = None
    for attempt in range(s.crtsh_retries + 1):
        try:
            with httpx.Client(timeout=s.crtsh_timeout_seconds, headers={"User-Agent": UA}) as c:
                r = c.get(CRTSH_URL, params=params)
            if r.status_code != 200:
                raise CtSourceError(f"crt.sh trả HTTP {r.status_code}")
            try:
                rows = r.json()
            except ValueError as e:
                raise CtSourceError("crt.sh trả dữ liệu không phải JSON") from e
            break
        except (httpx.HTTPError, CtSourceError) as e:
            last_err = e
            if on_retry:
                on_retry(attempt + 1, str(e))
            if attempt < s.crtsh_retries:
                time.sleep(2 * (attempt + 1))
    else:
        raise CtSourceError(f"crt.sh không khả dụng: {last_err}")

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)
    out: dict[str, CtRecord] = {}
    for row in rows:
        nb = _parse_dt(row.get("not_before"))
        if nb and nb < cutoff:
            continue
        names = {n.strip().lower().lstrip("*.") for n in (row.get("name_value") or "").split("\n") if n.strip()}
        cn = (row.get("common_name") or "").lower().lstrip("*.")
        if cn:
            names.add(cn)
        for n in names:
            if keyword.lower() not in n.replace("-", "").replace(".", "") and keyword.lower() not in n:
                continue
            rec = out.get(n)
            if rec is None or (nb and rec.not_before and nb < rec.not_before):
                out[n] = CtRecord(domain=n, source="crtsh", issuer=row.get("issuer_name"), not_before=nb,
                                  not_after=_parse_dt(row.get("not_after")), san_domains=sorted(names)[:50],
                                  crtsh_id=row.get("id"), common_name=cn or None)
    return list(out.values())


def parse_nrd_file(text: str) -> list[CtRecord]:
    out = []
    for line in text.splitlines():
        d = line.strip().lower().split(",")[0]
        if d and "." in d and not d.startswith("#"):
            out.append(CtRecord(domain=d, source="nrd_import"))
    return out
