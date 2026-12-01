from app.services.brand_seed import BRANDS
from app.services.scoring import BrandRule, build_needles, quick_prefilter, score_domain, skeleton

RULES = [BrandRule(i, b["slug"], b["name"], b["category"], b["keywords"], b["domains"]) for i, b in enumerate(BRANDS, 1)]


def s(d):
    return score_domain(d, RULES)


def test_official_domains_whitelisted():
    for d in ["momo.vn", "payment.momo.vn", "vietcombank.com.vn", "dichvucong.gov.vn", "abc.gov.vn"]:
        r = s(d)
        assert r.whitelisted, d
        assert r.lookalike_score == 0


def test_clear_lookalikes_score_high():
    for d, brand in [
        ("vssid-capnhat.com", "VssID / BHXH"),
        ("momo-hoantien.xyz", "MoMo"),
        ("hotro-vietcombank.top", "Vietcombank"),
        ("dichvucong-gov.vip", "Cổng Dịch vụ công"),
        ("taiapp-vneid.cc", "VNeID"),
    ]:
        r = s(d)
        assert r.suspected_brand == brand, (d, r.suspected_brand)
        assert r.lookalike_score >= 0.6, (d, r.lookalike_score)  # ngưỡng chuyển tầng mặc định = 0.5


def test_homoglyph_and_typo():
    r = s("rnomo-vn.com")  # rn → m
    assert r.suspected_brand == "MoMo" and "homoglyph" in r.filtering_explanation
    r = s("vietcombamk.com")  # 1 ký tự
    assert r.suspected_brand == "Vietcombank" and r.signals.get("brand_typo")
    r = s("xn--mmo-ued.com")  # IDN
    assert "IDN" in r.filtering_explanation or r.unicode_domain != r.domain


def test_ambiguous_short_keyword_needs_token():
    # "thue" = thuê (cho thuê xe) → không được coi là giả mạo cơ quan Thuế
    assert s("thuexedulich.vn").suspected_brand is None
    assert s("chothuenha24h.com").suspected_brand is None
    # nhưng đứng thành token riêng + từ mồi thì vẫn bắt
    r = s("thue-hoantien.top")
    assert r.suspected_brand == "Thuế / eTax" and r.lookalike_score >= 0.5


def test_unrelated_and_lure_only_stay_low():
    assert s("google.com").lookalike_score < 0.3
    r = s("hotro-capnhat.xyz")  # chỉ có từ mồi, không thương hiệu
    assert r.suspected_brand is None and r.lookalike_score <= 0.3


def test_brand_name_alone_is_not_verdict():
    r = s("momo.shop")
    assert "chưa phải kết luận" in r.filtering_explanation


def test_skeleton():
    assert skeleton("vіetcоmbank") == "vietcombank"  # Cyrillic і, о
    assert skeleton("rnomo") == "momo"


def test_prefilter():
    needles = build_needles(RULES)
    assert quick_prefilter("secure-momo-login.com", needles)
    assert quick_prefilter("xn--80ak6aa92e.com", needles)
    assert not quick_prefilter("waldviertler-schuhwerkstatt.at", needles)


def test_false_positives_seen_on_live_ct_stream():
    # quan sát thật ngày 2026-12-02
    assert s("67wnq695zacq1mps5zjdiolwt9jcjcyy.mq.ap-southeast-2.amazonaws.com").suspected_brand is None
    assert s("prodwestwbiamservicesappservice01-3.digitalcopycart.wb.com").suspected_brand is None
    # nhưng trang lừa trên hạ tầng đám mây vẫn bị bắt
    assert s("momo-hoantien.pages.dev").suspected_brand == "MoMo"
    assert s("momohoantien.com").suspected_brand == "MoMo"


def test_more_live_false_positives_are_below_threshold():
    for d in ["ylpuynp-tcb-aws-orgadmin.us-east-1.aws.snowflake.com", "vss-cache-nonprod.redis.cache.windows.net",
              "dvc-us.com", "mail.mps-in.com", "support.tfbank.lv", "www.cimbbankberhad.com.ph",
              "download-services.de", "www.support-service.org", "it-service-app.de"]:
        assert s(d).lookalike_score < 0.5, (d, s(d).lookalike_score, s(d).filtering_explanation)


def test_short_keyword_plus_lure_still_candidate():
    assert s("vcb-hotro-khachhang.com").lookalike_score >= 0.5
    assert s("dvc-gov-capnhat.top").lookalike_score >= 0.5
