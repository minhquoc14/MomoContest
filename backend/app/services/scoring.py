"""TẦNG 2 – Lọc tên miền nghi vấn. KHÔNG dùng AI: code xác định, giải thích được, trọng số cấu hình được.

Nguyên tắc: không kết luận độc hại chỉ vì chứa tên thương hiệu hay dùng TLD rẻ. Điểm ở đây chỉ để
XẾP HẠNG ứng viên cho các tầng sau, không phải phán quyết.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

import tldextract
from rapidfuzz.distance import Levenshtein

_extract = tldextract.TLDExtract(suffix_list_urls=())  # dùng snapshot đóng gói, không gọi mạng

DEFAULT_WEIGHTS: dict[str, float] = {
    "brand_exact": 0.55,       # nhãn chứa nguyên từ khoá thương hiệu
    "brand_homoglyph": 0.65,   # chỉ khớp sau khi quy đổi ký tự trông giống nhau (rn→m, Cyrillic…)
    "brand_typo": 0.45,        # cách 1–2 ký tự (Levenshtein), kiểu dnstwist
    "lure_word": 0.18,         # mỗi từ mồi (tối đa 2 lần)
    "risky_tld": 0.15,
    "idn": 0.10,
    "gov_impersonation": 0.20,  # thương hiệu nhà nước + token "gov" nhưng không phải .gov.vn
    "brand_weak": 0.35,
    "weak_brand_with_lure": 0.15,  # token ngắn + từ mồi (vd vcb-hotro) đáng ngờ hơn hẳn        # token ngắn/chung chung (tcb, vss, dvc…) – một mình không vượt ngưỡng 0.5
    "foreign_cctld_factor": 0.7,
    "subdomain_only_factor": 0.75,
}

# Hosting miễn phí hay bị kẻ gian dùng: thương hiệu nằm ở subdomain vẫn tính đủ điểm
FREE_HOSTING = {
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "github.io", "glitch.me",
    "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com", "ngrok.io", "ngrok-free.app", "onrender.com",
    "herokuapp.com", "replit.app", "surge.sh", "r2.dev", "azurewebsites.net", "appspot.com", "my.canva.site",
    "webflow.io", "framer.app", "carrd.co", "duckdns.org", "trycloudflare.com",
}
# ccTLD ngoài VN thường gặp trong dương tính giả (ngân hàng nước ngoài có tên na ná)
FOREIGN_CCTLD_HINT = {
    "de", "lv", "it", "dk", "ph", "ru", "uk", "fr", "nl", "pl", "es", "se", "no", "fi", "at", "ch", "be", "cz", "br",
    "in", "id", "my", "jp", "kr", "au", "ca", "mx", "ar", "tr", "ua", "ro", "hu", "pt", "gr", "za", "ng", "pk", "bd",
}

LURE_WORDS = [
    "hotro", "hoantien", "capnhat", "xacthuc", "dinhdanh", "taiapp", "download", "app", "gov", "vn",
    "khaibao", "dangky", "dangnhap", "login", "verify", "update", "support", "cskh", "nhantien", "uudai",
    "kyc", "ekyc", "baomat", "mobile", "apk", "online",
    "khachhang", "nganhang", "chuyentien", "nhanqua", "quatang", "trungthuong", "vaytien", "giaingan", "hoandon",
]
# "app", "vn", "mobile", "online" rất phổ biến → chỉ tính khi đứng thành token riêng
WEAK_LURES = {"app", "vn", "mobile", "online", "gov", "apk"}

RISKY_TLDS = {"xyz", "top", "cc", "shop", "vip", "icu", "online", "site", "click", "buzz", "cyou", "sbs", "cfd", "lol", "store", "info"}

# Bảng quy đổi ký tự giống nhau (rút gọn từ Unicode confusables + mẹo gõ phổ biến)
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ӏ": "l", "ԁ": "d",
    "ɡ": "g", "ν": "v", "ο": "o", "α": "a", "ı": "i", "ⅼ": "l", "ｍ": "m", "ɑ": "a",
    "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b",
}
MULTI_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u")]


@dataclass
class BrandRule:
    brand_id: int | None
    slug: str
    name: str
    category: str
    keywords: list[str]
    official_domains: list[str]


@dataclass
class ScoreResult:
    domain: str
    unicode_domain: str
    registered_domain: str
    lookalike_score: float
    suspected_brand: str | None
    suspected_brand_id: int | None
    matched_keywords: list[str] = field(default_factory=list)
    suspicious_patterns: list[str] = field(default_factory=list)
    filtering_explanation: str = ""
    whitelisted: bool = False
    signals: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "lookalike_score": self.lookalike_score,
            "suspected_brand": self.suspected_brand,
            "matched_keywords": self.matched_keywords,
            "suspicious_patterns": self.suspicious_patterns,
            "filtering_explanation": self.filtering_explanation,
            "whitelisted": self.whitelisted,
            "signals": self.signals,
            "registered_domain": self.registered_domain,
            "unicode_domain": self.unicode_domain,
        }


def to_unicode(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna") if "xn--" in domain else domain
    except UnicodeError:
        return domain


def skeleton(s: str) -> str:
    """Quy về dạng 'xương' để bắt homoglyph: bỏ dấu, đổi ký tự giống nhau, bỏ gạch."""
    s = unicodedata.normalize("NFKD", s.lower())
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.replace("đ", "d")
    s = "".join(HOMOGLYPHS.get(ch, ch) for ch in s)
    for a, b in MULTI_HOMOGLYPHS:
        s = s.replace(a, b)
    return re.sub(r"[^a-z]", "", s)


def tokens_of(label_str: str) -> list[str]:
    # chỉ tách theo dấu chấm/gạch; KHÔNG tách theo ranh giới chữ-số (tránh "1mps5" → token "mps")
    return [t for t in re.split(r"[^a-z0-9]+", label_str.lower()) if t]


def is_whitelisted(domain: str, rules: list[BrandRule]) -> str | None:
    d = domain.lower().rstrip(".")
    if d.endswith(".gov.vn") or d == "gov.vn":
        return "Tên miền .gov.vn (cơ quan nhà nước thật)"
    for r in rules:
        for od in r.official_domains:
            od = od.lower()
            if d == od or d.endswith("." + od):
                return f"Tên miền chính thức của {r.name} ({od})"
    return None


# Chỉ các tên thương hiệu ĐẶC TRƯNG mới được khớp dạng chuỗi con (vd "momohoantien").
# Mọi từ khoá khác (ngắn, đa nghĩa như "thue"=thuê, hay là từ thông dụng như "mservice", "baohiem")
# phải đứng thành token riêng. Rút ra từ dương tính giả quan sát được trên luồng CT thật 2026-12-02.
SUBSTRING_OK = {
    "momo", "vssid", "bhxh", "baohiemxahoi", "vneid", "vietcombank", "vcbdigibank", "techcombank", "mbbank", "bidv",
    "vietinbank", "agribank", "tpbank", "zalopay", "vnpay", "etax", "thuedientu", "tongcucthue", "dichvucong",
    "bocongan", "botaichinh", "evnhcmc", "evnhanoi", "etaxmobile", "dinhdanhdientu",
}


def _keyword_requires_token(kw: str) -> bool:
    return kw not in SUBSTRING_OK


def score_domain(domain: str, rules: list[BrandRule], weights: dict[str, float] | None = None) -> ScoreResult:
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    domain = domain.lower().strip().lstrip("*.").rstrip(".")
    uni = to_unicode(domain)
    ext = _extract(domain)
    registered = ".".join(p for p in [ext.domain, ext.suffix] if p)
    suffix = ext.suffix or ""
    tld = suffix.split(".")[-1] if suffix else ""

    res = ScoreResult(domain=domain, unicode_domain=uni, registered_domain=registered, lookalike_score=0.0,
                      suspected_brand=None, suspected_brand_id=None)

    wl = is_whitelisted(domain, rules)
    if wl:
        res.whitelisted = True
        res.filtering_explanation = f"Bỏ qua: {wl}."
        return res

    # Phần do chủ tên miền kiểm soát: subdomain + domain (bỏ hậu tố công cộng)
    owned = ".".join(p for p in [ext.subdomain, ext.domain] if p)
    owned_uni = to_unicode(owned) if "xn--" in owned else owned
    raw_flat = re.sub(r"[^a-z0-9]", "", owned.lower())
    toks = tokens_of(owned)
    skel = skeleton(owned_uni)
    skel_tokens = [skeleton(t) for t in re.split(r"[.\-]", owned_uni) if t]

    best: tuple[float, BrandRule | None, dict[str, float], list[str], list[str]] = (0.0, None, {}, [], [])

    for rule in rules:
        sig: dict[str, float] = {}
        kws: list[str] = []
        pats: list[str] = []
        for kw in rule.keywords:
            kw = kw.lower()
            need_tok = _keyword_requires_token(kw)
            exact = (kw in toks) if need_tok else (kw in raw_flat)
            if exact:
                if need_tok:  # từ khoá ngắn/chung chung: tự nó không đủ vượt ngưỡng
                    sig["brand_weak"] = max(sig.get("brand_weak", 0), w["brand_weak"])
                    pats.append(f"có token “{kw}” (từ khoá ngắn, cần thêm tín hiệu khác)")
                else:
                    sig["brand_exact"] = w["brand_exact"]
                    pats.append(f"chứa từ khoá thương hiệu “{kw}”")
                kws.append(kw)
                continue
            homo = (kw in skel_tokens) if need_tok else (kw in skel)
            if homo and not need_tok:
                sig["brand_homoglyph"] = w["brand_homoglyph"]
                kws.append(kw)
                pats.append(f"giả dạng “{kw}” bằng ký tự trông giống nhau (homoglyph)")
                continue
            if not need_tok and len(kw) >= 5:  # chỉ bắt lỗi gõ với tên thương hiệu đặc trưng
                max_d = 1 if len(kw) < 8 else 2
                for t in set(toks) | set(skel_tokens):
                    if abs(len(t) - len(kw)) <= max_d and t != kw:
                        d = Levenshtein.distance(t, kw)
                        if 0 < d <= max_d:
                            sig["brand_typo"] = w["brand_typo"]
                            kws.append(kw)
                            pats.append(f"“{t}” cách “{kw}” {d} ký tự (lỗi gõ cố ý)")
                            break
        if not sig:
            continue
        brand_part = 1.0
        for v in sig.values():
            brand_part *= (1 - v)
        brand_score = 1 - brand_part
        if brand_score > best[0]:
            best = (brand_score, rule, sig, kws, pats)

    brand_score, rule, sig, kws, pats = best
    extra: dict[str, float] = {}
    extra_pats: list[str] = []

    lures = []
    for lw in LURE_WORDS:
        if lw in WEAK_LURES:
            if lw in toks:
                lures.append(lw)
        elif lw in raw_flat and not any(lw in k for k in kws):
            lures.append(lw)
    if lures:
        extra["lure_word"] = min(2, len(lures)) * w["lure_word"]
        extra_pats.append("từ mồi: " + ", ".join(lures[:5]))
        if "brand_weak" in sig and "brand_exact" not in sig:
            extra["weak_brand_with_lure"] = w["weak_brand_with_lure"]
    if tld in RISKY_TLDS:
        extra["risky_tld"] = w["risky_tld"]
        extra_pats.append(f"đuôi .{tld} hay bị lạm dụng")
    if "xn--" in domain:
        extra["idn"] = w["idn"]
        extra_pats.append(f"tên miền quốc tế hoá (IDN): {uni}")
    if rule and rule.category == "government" and ("gov" in toks) and not domain.endswith(".gov.vn"):
        extra["gov_impersonation"] = w["gov_impersonation"]
        extra_pats.append("có “gov” nhưng không phải tên miền .gov.vn")

    if rule is None:
        # Không có thương hiệu: tín hiệu phụ không đủ để thành ứng viên → nén điểm
        aux = sum(extra.values())
        res.lookalike_score = round(min(0.3, aux * 0.5), 3)
        res.signals = extra
        res.suspicious_patterns = extra_pats
        res.filtering_explanation = (
            "Không khớp thương hiệu nào trong danh sách bảo vệ. "
            + ("Chỉ có tín hiệu phụ (" + "; ".join(extra_pats) + ")." if extra_pats else "")
        ).strip()
        return res

    # Kết hợp kiểu noisy-OR: tín hiệu phụ chỉ khuếch đại khi đã có tín hiệu thương hiệu
    remain = 1 - brand_score
    for v in extra.values():
        remain *= (1 - v)
    score = 1 - remain

    # Hệ số giảm: ngữ cảnh không phải Việt Nam / thương hiệu chỉ nằm ở subdomain của hạ tầng lớn
    damp = 1.0
    if suffix and suffix.split(".")[-1] in FOREIGN_CCTLD_HINT and not suffix.endswith("vn"):
        damp *= w["foreign_cctld_factor"]
        extra_pats.append(f"đuôi quốc gia .{suffix} (ngoài Việt Nam) – giảm điểm")
    brand_in_regdomain = any(k in re.sub(r"[^a-z0-9]", "", (ext.domain or "").lower()) or k in skeleton(ext.domain or "")
                             for k in kws)
    if not brand_in_regdomain and registered not in FREE_HOSTING:
        damp *= w["subdomain_only_factor"]
        extra_pats.append(f"từ khoá chỉ nằm ở tên miền con của {registered} – giảm điểm")
    score = round(min(1.0, score * damp), 3)

    res.lookalike_score = score
    res.suspected_brand = rule.name
    res.suspected_brand_id = rule.brand_id
    res.matched_keywords = sorted(set(kws))
    res.suspicious_patterns = pats + extra_pats
    res.signals = {**sig, **extra}
    res.filtering_explanation = (
        f"Nghi nhái {rule.name}: " + "; ".join(res.suspicious_patterns)
        + f". Điểm giống tên {score:.2f}. Lưu ý: đây chỉ là điểm xếp hạng để ưu tiên kiểm tra, chưa phải kết luận lừa đảo."
    )
    return res


def quick_prefilter(domain: str, needles: list[str]) -> bool:
    """Bộ lọc siêu rẻ cho luồng CT (hàng nghìn tên miền/giây) trước khi chấm điểm đầy đủ."""
    d = domain.lower()
    if "xn--" in d:
        return True
    flat = re.sub(r"[^a-z0-9]", "", d)
    return any(n in flat for n in needles)


def build_needles(rules: list[BrandRule]) -> list[str]:
    """Chuỗi con rẻ để lọc sơ: từ khoá dài ≥5 + từ khoá ngắn kèm vài biến thể homoglyph phổ biến."""
    out: set[str] = set()
    for r in rules:
        for kw in r.keywords:
            kw = kw.lower()
            out.add(kw)
            if len(kw) >= 5:
                out.add(kw.replace("m", "rn"))
                out.add(kw.replace("o", "0"))
                out.add(kw.replace("i", "1").replace("l", "1"))
                # bắt lỗi gõ 1 ký tự bằng các mảnh dài
                out.add(kw[: len(kw) // 2 + 1])
                out.add(kw[len(kw) // 2 - 1:])
    return sorted(n for n in out if len(n) >= 3)
