"""TẦNG 3 – Thu thập website an toàn (KHÔNG AI).

- Playwright headless, mỗi lần một browser context mới (không lưu cookie/storage).
- MỌI request (kể cả ảnh, script, chuyển hướng) đi qua netguard.check_url → chặn SSRF/mạng nội bộ.
- Giả lập Android (cloaking hay chỉ hiện nội dung độc với điện thoại), có thể chạy lại với Desktop.
- Không bao giờ mở/chạy file tải về; chỉ ghi nhận link .apk và sự kiện download.
- Nội dung trang là DỮ LIỆU KHÔNG ĐÁNG TIN: chỉ lưu và chuyển cho AI dưới dạng dữ liệu được rào lại.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import dns.resolver
import httpx
import imagehash
from PIL import Image

from app.core.config import get_settings
from app.core.netguard import BlockedDestination, UnresolvableHost, check_url

UA_PROFILES = {
    "android": {
        "user_agent": "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "viewport": {"width": 412, "height": 915}, "is_mobile": True, "has_touch": True, "device_scale_factor": 2,
    },
    "desktop": {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "viewport": {"width": 1366, "height": 900}, "is_mobile": False, "has_touch": False, "device_scale_factor": 1,
    },
}

PARKED_PATTERNS = [
    r"this domain (is|may be) for sale", r"buy this domain", r"domain (is )?parked", r"parkingcrew", r"sedoparking",
    r"bodis", r"dan\.com", r"afternic", r"hugedomains", r"tên miền (này )?(đang )?được rao bán", r"domain has expired",
    r"future home of something", r"coming soon", r"index of /", r"welcome to nginx", r"apache2 .* default page",
    r"cpanel", r"website is under construction",
]
PARKING_NS = ("sedoparking", "parkingcrew", "bodis", "above.com", "dan.com", "afternic", "parklogic", "namebrightdns")
CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
APK_CT = "application/vnd.android.package-archive"


@dataclass
class CollectResult:
    url: str
    profile: str
    collected_at: datetime
    final_url: str | None = None
    http_status: int | None = None
    title: str | None = None
    site_status: str = "UNKNOWN"
    html: str | None = None
    text: str | None = None
    screenshot_png: bytes | None = None
    favicon_hash: str | None = None
    redirect_chain: list[dict] = field(default_factory=list)
    apk_links: list[dict] = field(default_factory=list)
    blocked_requests: list[str] = field(default_factory=list)
    infra: dict = field(default_factory=dict)
    error: str | None = None


# ---------------- Hạ tầng ----------------

def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = 6
    r.timeout = 3
    return r


def dns_records(domain: str) -> dict:
    out: dict[str, list[str]] = {}
    r = _resolver()
    for rtype in ("A", "AAAA", "NS", "MX", "CNAME"):
        try:
            out[rtype] = sorted({a.to_text().rstrip(".") for a in r.resolve(domain, rtype)})
        except Exception:
            out[rtype] = []
    return out


def asn_lookup(ip: str) -> dict:
    """Team Cymru IP→ASN qua DNS (miễn phí, công khai)."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return {}
        q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
        txt = _resolver().resolve(q, "TXT")[0].to_text().strip('"')
        asn, prefix, cc, registry, _ = [x.strip() for x in txt.split("|")]
        name = ""
        try:
            name = _resolver().resolve(f"AS{asn.split()[0]}.asn.cymru.com", "TXT")[0].to_text().strip('"').split("|")[-1].strip()
        except Exception:
            pass
        return {"asn": asn.split()[0], "prefix": prefix, "country": cc, "registry": registry, "as_name": name}
    except Exception:
        return {}


def rdap_lookup(domain: str) -> dict:
    """RDAP qua rdap.org (chuyển tiếp tới registry). .vn hiện không có RDAP công khai → ghi nhận giới hạn."""
    try:
        with httpx.Client(timeout=12, follow_redirects=True, headers={"Accept": "application/rdap+json"}) as c:
            r = c.get(f"https://rdap.org/domain/{domain}")
        if r.status_code != 200:
            return {"available": False, "note": f"RDAP HTTP {r.status_code}"}
        j = r.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
        registrar, abuse = None, None
        for ent in j.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                vc = ent.get("vcardArray", [None, []])[1]
                registrar = next((v[3] for v in vc if v[0] == "fn"), registrar)
                for sub in ent.get("entities", []):
                    if "abuse" in (sub.get("roles") or []):
                        svc = sub.get("vcardArray", [None, []])[1]
                        abuse = {"email": next((v[3] for v in svc if v[0] == "email"), None),
                                 "phone": next((v[3] for v in svc if v[0] == "tel"), None)}
        return {"available": True, "registrar": registrar, "registrar_abuse": abuse,
                "registered": events.get("registration"), "expires": events.get("expiration"),
                "status": j.get("status", []), "nameservers": [n.get("ldhName", "").lower() for n in j.get("nameservers", [])]}
    except Exception as e:
        return {"available": False, "note": f"RDAP lỗi: {type(e).__name__}"}


def collect_infra(domain: str) -> dict:
    recs = dns_records(domain)
    ips = recs.get("A", [])
    asn = asn_lookup(ips[0]) if ips else {}
    cf = any(ipaddress.ip_address(ip) in net for ip in ips for net in CLOUDFLARE_NETS)
    rdap = rdap_lookup(domain)
    ns = recs.get("NS") or rdap.get("nameservers", [])
    return {"dns": recs, "ips": ips, "asn": asn, "behind_cloudflare": cf or asn.get("asn") == "13335",
            "nameservers": ns, "parking_ns": any(p in n for n in ns for p in PARKING_NS), "rdap": rdap,
            "collected_at": datetime.now(timezone.utc).isoformat()}


# ---------------- Băm / đặc trưng ----------------

def simhash64(text: str) -> str:
    toks = re.findall(r"[a-zA-Z0-9_\-]{2,}", text.lower())
    shingles = [" ".join(toks[i:i + 3]) for i in range(max(1, len(toks) - 2))]
    v = [0] * 64
    for sh in shingles:
        h = int(hashlib.md5(sh.encode()).hexdigest()[:16], 16)
        for i in range(64):
            v[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i in range(64):
        if v[i] > 0:
            out |= 1 << i
    return f"{out:016x}"


def simhash_distance(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def phash_png(png: bytes) -> str | None:
    try:
        return str(imagehash.phash(Image.open(io.BytesIO(png)).convert("RGB")))
    except Exception:
        return None


def phash_similarity(a: str | None, b: str | None) -> float | None:
    if not a or not b:
        return None
    d = imagehash.hex_to_hash(a) - imagehash.hex_to_hash(b)
    return round(max(0.0, 1 - d / 64), 3)


def is_parked(title: str | None, text: str | None, infra: dict) -> bool:
    if infra.get("parking_ns"):
        return True
    blob = f"{title or ''}\n{(text or '')[:4000]}".lower()
    return any(re.search(p, blob) for p in PARKED_PATTERNS) and len((text or "").strip()) < 2500


# ---------------- Trình duyệt ----------------

async def collect_site(domain: str, profile: str = "android", url: str | None = None) -> CollectResult:
    from playwright.async_api import async_playwright

    s = get_settings()
    url = url or f"https://{domain}/"
    res = CollectResult(url=url, profile=profile, collected_at=datetime.now(timezone.utc))
    try:
        await asyncio.to_thread(check_url, url)
    except UnresolvableHost as e:
        res.site_status, res.error = "UNREACHABLE", str(e)
        return res
    except BlockedDestination as e:
        res.site_status, res.error = "BLOCKED", str(e)
        return res

    host_cache: dict[str, bool] = {}

    def allowed(u: str) -> bool:
        p = urlsplit(u)
        if p.scheme in ("data", "blob", "about"):
            return True
        key = f"{p.scheme}://{p.hostname}:{p.port}"
        if key not in host_cache:
            try:
                check_url(u)
                host_cache[key] = True
            except BlockedDestination:
                host_cache[key] = False
        return host_cache[key]

    prof = UA_PROFILES[profile]
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        try:
            ctx = await browser.new_context(
                user_agent=prof["user_agent"], viewport=prof["viewport"], is_mobile=prof["is_mobile"],
                has_touch=prof["has_touch"], device_scale_factor=prof["device_scale_factor"], locale="vi-VN",
                timezone_id="Asia/Ho_Chi_Minh", accept_downloads=False, ignore_https_errors=True,
                java_script_enabled=True, service_workers="block")
            page = await ctx.new_page()

            async def route_handler(route):
                req = route.request
                if not await asyncio.to_thread(allowed, req.url):
                    res.blocked_requests.append(req.url[:200])
                    await route.abort("blockedbyclient")
                    return
                await route.continue_()

            await page.route("**/*", route_handler)

            def on_response(resp):
                ct = (resp.headers or {}).get("content-type", "")
                if APK_CT in ct or resp.url.lower().split("?")[0].endswith(".apk"):
                    res.apk_links.append({"url": resp.url, "via": "network_response", "content_type": ct})

            page.on("response", on_response)
            page.on("download", lambda d: res.apk_links.append({"url": d.url, "via": "download_event",
                                                                 "suggested_filename": d.suggested_filename}))
            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=s.collect_timeout_ms)
            except Exception as e:
                if url.startswith("https://"):
                    # thử HTTP nếu HTTPS lỗi
                    resp = await page.goto(f"http://{domain}/", wait_until="domcontentloaded", timeout=s.collect_timeout_ms)
                    res.url = f"http://{domain}/"
                else:
                    raise e
            try:
                await page.wait_for_load_state("networkidle", timeout=6000)
            except Exception:
                pass
            if resp is not None:
                res.http_status = resp.status
                chain, r = [], resp.request
                while r.redirected_from is not None and len(chain) < s.collect_max_redirects + 1:
                    r = r.redirected_from
                    chain.append(r.url)
                res.redirect_chain = [{"url": u} for u in reversed(chain)] + [{"url": page.url, "final": True}]
                if len(chain) > s.collect_max_redirects:
                    res.error = "Vượt giới hạn chuyển hướng"
            res.final_url = page.url
            # Playwright không chặn từng bước chuyển hướng → kiểm tra lại toàn chuỗi; vi phạm thì huỷ nội dung
            for hop in [h["url"] for h in res.redirect_chain] + [page.url]:
                if not await asyncio.to_thread(allowed, hop):
                    res.site_status = "BLOCKED"
                    res.error = f"Chuyển hướng tới đích bị chặn (SSRF): {hop[:120]}"
                    return res
            res.title = (await page.title())[:500]
            html = await page.content()
            res.html = html[: s.collect_max_html_bytes]
            try:
                res.text = (await page.inner_text("body", timeout=3000))[:20000]
            except Exception:
                res.text = re.sub(r"<[^>]+>", " ", html)[:20000]
            res.screenshot_png = await page.screenshot(full_page=False, type="png")
            # link APK trong DOM
            hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => [e.href, (e.innerText||'').trim().slice(0,80)])")
            for href, label in hrefs:
                low = href.lower()
                if low.split("?")[0].endswith(".apk") or "apk" in low.rsplit("/", 1)[-1] or re.search(r"tải|download|cài đặt", label.lower()):
                    if low.split("?")[0].endswith(".apk") or "apk" in low:
                        res.apk_links.append({"url": href, "via": "anchor", "label": label})
            # favicon
            icon = await page.eval_on_selector("link[rel*='icon']", "e => e.href") if await page.query_selector("link[rel*='icon']") else urljoin(page.url, "/favicon.ico")
            if icon and await asyncio.to_thread(allowed, icon):
                try:
                    r = await page.request.get(icon, timeout=8000, max_redirects=2)
                    if r.ok:
                        body = await r.body()
                        if 0 < len(body) < 500_000:
                            res.favicon_hash = hashlib.sha256(body).hexdigest()
                except Exception:
                    pass
            res.site_status = "ACTIVE"
        except Exception as e:
            res.error = f"{type(e).__name__}: {str(e)[:300]}"
            res.site_status = "UNREACHABLE"
        finally:
            await browser.close()

    # khử trùng lặp link apk
    seen, uniq = set(), []
    for a in res.apk_links:
        if a["url"] not in seen:
            seen.add(a["url"])
            uniq.append(a)
    res.apk_links = uniq[:10]
    return res


def save_evidence(domain_id: int, res: CollectResult) -> dict:
    """Lưu ảnh + HTML vào kho bằng chứng, trả đường dẫn tương đối và các mã băm."""
    s = get_settings()
    stamp = res.collected_at.strftime("%Y%m%dT%H%M%S")
    folder = s.evidence_dir / f"d{domain_id}"
    folder.mkdir(parents=True, exist_ok=True)
    out: dict = {}
    if res.screenshot_png:
        p = folder / f"{stamp}_{res.profile}.png"
        p.write_bytes(res.screenshot_png)
        out["screenshot_path"] = str(p.relative_to(s.evidence_dir)).replace("\\", "/")
        out["screenshot_phash"] = phash_png(res.screenshot_png)
    if res.html:
        p = folder / f"{stamp}_{res.profile}.html.txt"  # đuôi .txt: không bao giờ phục vụ như HTML
        p.write_text(res.html, encoding="utf-8", errors="replace")
        out["html_path"] = str(p.relative_to(s.evidence_dir)).replace("\\", "/")
        out["html_sha256"] = hashlib.sha256(res.html.encode("utf-8", "replace")).hexdigest()
        out["html_simhash"] = simhash64(res.html)
    return out


def evidence_abspath(rel: str) -> Path:
    s = get_settings()
    p = (s.evidence_dir / rel).resolve()
    if not str(p).startswith(str(s.evidence_dir.resolve())):
        raise ValueError("Đường dẫn bằng chứng không hợp lệ")
    return p
