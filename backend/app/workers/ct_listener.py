"""Tiến trình nghe luồng Certificate Transparency 24/7 (nguồn chính của Tầng 1).

Đọc từ certstream-server-go tự vận hành (đọc thẳng các nhật ký CT công khai). Mỗi giây có hàng nghìn tên miền;
bộ lọc chuỗi con rẻ chạy trước, chỉ tên miền lọt qua mới được chấm điểm đầy đủ và ghi DB.

Chạy: python -m app.workers.ct_listener
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone

import websockets

from app.core.config import get_settings
from app.core.db import session_scope
from app.models import AppSetting
from app.services.ct_sources import CtRecord
from app.services.domain_store import get_setting, load_rules, lookalike_weights, upsert_scored_domain
from app.services.scoring import build_needles, quick_prefilter

log = logging.getLogger("ct_listener")
RULE_REFRESH_SECONDS = 300
STATS_FLUSH_SECONDS = 60


class Stats:
    def __init__(self):
        self.reset()

    def reset(self):
        self.certs = 0
        self.names = 0
        self.prefiltered = 0
        self.stored = 0
        self.candidates = 0


def flush_stats(st: Stats) -> None:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    key = f"ct_stats:{day}"
    with session_scope() as db:
        row = db.get(AppSetting, key)
        cur = dict(row.value) if row else {}
        for k in ("certs", "names", "prefiltered", "stored", "candidates"):
            cur[k] = cur.get(k, 0) + getattr(st, k)
        cur["last_flush"] = datetime.now(timezone.utc).isoformat()
        if row:
            row.value = cur
        else:
            db.add(AppSetting(key=key, value=cur))
        live = db.get(AppSetting, "ct_listener_heartbeat")
        hb = {"ts": cur["last_flush"], "certs_last_minute": st.certs}
        if live:
            live.value = hb
        else:
            db.add(AppSetting(key="ct_listener_heartbeat", value=hb))


def handle_batch(batch: list[CtRecord], rules, weights, threshold, st: Stats) -> None:
    with session_scope() as db:
        for rec in batch:
            dom, sc = upsert_scored_domain(db, rec, rules, weights, threshold)
            if dom is not None:
                st.stored += 1
                if sc["lookalike_score"] >= threshold:
                    st.candidates += 1
                    log.info("ỨNG VIÊN %s (%s, %.2f)", rec.domain, sc["suspected_brand"], sc["lookalike_score"])


async def run() -> None:
    s = get_settings()
    st = Stats()
    rules = needles = weights = None
    threshold = s.lookalike_threshold
    last_rules = last_flush = 0.0
    seen_recent: dict[str, float] = {}

    while True:
        try:
            async with websockets.connect(s.certstream_url.replace("/domains-only", "/"), max_size=2**23,
                                          ping_interval=20, open_timeout=30) as ws:
                log.info("Đã kết nối luồng CT: %s", s.certstream_url)
                pending: list[CtRecord] = []
                while True:
                    now = time.time()
                    if rules is None or now - last_rules > RULE_REFRESH_SECONDS:
                        with session_scope() as db:
                            rules = load_rules(db)
                            weights = lookalike_weights(db)
                            threshold = get_setting(db, "scan_limits", {"lookalike_threshold": s.lookalike_threshold})["lookalike_threshold"]
                        needles = build_needles(rules)
                        last_rules = now
                    raw = await asyncio.wait_for(ws.recv(), timeout=60)
                    msg = json.loads(raw)
                    if msg.get("message_type") != "certificate_update":
                        continue
                    data = msg["data"]
                    leaf = data.get("leaf_cert", {})
                    names = leaf.get("all_domains") or []
                    st.certs += 1
                    st.names += len(names)
                    hits = [n for n in names if quick_prefilter(n, needles)]
                    if hits:
                        st.prefiltered += len(hits)
                        nb = datetime.fromtimestamp(leaf["not_before"], timezone.utc) if leaf.get("not_before") else None
                        na = datetime.fromtimestamp(leaf["not_after"], timezone.utc) if leaf.get("not_after") else None
                        issuer = (leaf.get("issuer") or {}).get("aggregated")
                        for n in hits:
                            n = n.lower().lstrip("*.")
                            if seen_recent.get(n, 0) > now - 3600:
                                continue
                            seen_recent[n] = now
                            pending.append(CtRecord(domain=n, source="certstream", issuer=issuer, not_before=nb,
                                                    not_after=na, san_domains=[x.lower() for x in names][:50],
                                                    common_name=((leaf.get("subject") or {}).get("CN") or None)))
                    if pending and (len(pending) >= 50 or now - last_flush > 5):
                        await asyncio.to_thread(handle_batch, pending, rules, weights, threshold, st)
                        pending = []
                    if now - last_flush > STATS_FLUSH_SECONDS:
                        await asyncio.to_thread(flush_stats, st)
                        log.info("1 phút: %d chứng chỉ, %d tên miền, %d qua lọc sơ, %d lưu, %d ứng viên",
                                 st.certs, st.names, st.prefiltered, st.stored, st.candidates)
                        st.reset()
                        last_flush = now
                        if len(seen_recent) > 200_000:
                            seen_recent = {k: v for k, v in seen_recent.items() if v > now - 3600}
        except Exception as e:  # mất kết nối → thử lại
            log.warning("Luồng CT gián đoạn: %s – thử lại sau 5 giây", e)
            await asyncio.sleep(5)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(run())
