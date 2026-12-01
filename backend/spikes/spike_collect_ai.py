"""Spike: Tầng 3 + 4 trên một tên miền thật. Chạy: python -m spikes.spike_collect_ai <domain>"""
import asyncio, json, sys, time
from app.services.collector import collect_site, collect_infra
from app.ai.website import analyze_website, compute_risk, final_verdict

async def main(domain):
    t = time.time()
    res = await collect_site(domain, "android")
    infra = await asyncio.to_thread(collect_infra, domain)
    print("collect", round(time.time() - t, 1), "s", res.site_status, res.http_status, res.title, res.error)
    print("final", res.final_url, "apk", res.apk_links, "blocked", len(res.blocked_requests))
    print("infra", json.dumps({k: infra[k] for k in ("ips", "asn", "behind_cloudflare", "nameservers")}, ensure_ascii=False))
    print("rdap", json.dumps(infra["rdap"], ensure_ascii=False)[:300])
    if res.site_status != "ACTIVE":
        return
    open(f"spikes/{domain}.png", "wb").write(res.screenshot_png)
    out, meta = analyze_website(domain=domain, brand_name="MoMo", official_domains=["momo.vn"], scoring={},
                                title=res.title or "", text=res.text or "", html=res.html or "", final_url=res.final_url,
                                redirect_chain=res.redirect_chain, apk_links=res.apk_links, infra=infra,
                                screenshot_png=res.screenshot_png, reference_png=None)
    risk, br = compute_risk(0.55, None, out["validated"], out["validated"]["phishing_indicators"], bool(res.apk_links),
                            {"lookalike": 0.25, "visual": 0.2, "vlm": 0.45, "apk": 0.1})
    print("AI", meta.model, meta.latency_ms, "ms", meta.cost_usd, "USD")
    print(json.dumps(out["validated"], ensure_ascii=False, indent=1)[:2500])
    print("dropped", json.dumps(out["dropped"], ensure_ascii=False)[:600])
    print("risk", risk, final_verdict(out["validated"], risk, out["validated"]["phishing_indicators"]), br)

asyncio.run(main(sys.argv[1]))
