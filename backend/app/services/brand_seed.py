"""Danh mục thương hiệu ban đầu.

Tên miền/package ở đây là ĐẦU VÀO CẦN XÁC MINH: mặc định verified=False. Script
`python -m app.scripts.verify_official_apps` đối chiếu từng package với trang Google Play và
ghi lại nguồn + thời điểm. Không có SHA-256 chữ ký app thật trừ khi lấy được từ nguồn tin cậy.
"""

BRANDS: list[dict] = [
    # ---- Cơ quan nhà nước ----
    {"slug": "vssid", "name": "VssID / BHXH", "category": "government", "color": "#1565c0",
     "keywords": ["vssid", "bhxh", "baohiemxahoi", "baohiem", "vss"],
     "domains": ["baohiemxahoi.gov.vn", "vss.gov.vn"],
     "apps": [("com.bhxhapp", "VssID")]},
    {"slug": "thue", "name": "Thuế / eTax", "category": "government", "color": "#c62828",
     "keywords": ["thue", "gdt", "etax", "thuedientu", "tongcucthue", "cucthue", "etaxmobile"],
     "domains": ["gdt.gov.vn", "thuedientu.gdt.gov.vn"],
     "apps": [("com.etax.icanhan", "eTax Mobile")]},
    {"slug": "vneid", "name": "VNeID", "category": "government", "color": "#b71c1c",
     "keywords": ["vneid", "dinhdanhdientu", "vnid"],
     "domains": ["vneid.gov.vn"],
     "apps": [("com.vnid", "VNeID")]},
    {"slug": "bocongan", "name": "Bộ Công an", "category": "government", "color": "#2e7d32",
     "keywords": ["bocongan", "congan", "mps"],
     "domains": ["bocongan.gov.vn", "mps.gov.vn"], "apps": []},
    {"slug": "botaichinh", "name": "Bộ Tài chính", "category": "government", "color": "#ad1457",
     "keywords": ["botaichinh", "taichinh", "mof"],
     "domains": ["mof.gov.vn"], "apps": []},
    {"slug": "dichvucong", "name": "Cổng Dịch vụ công", "category": "government", "color": "#c62828",
     "keywords": ["dichvucong", "dvc"],
     "domains": ["dichvucong.gov.vn"], "apps": []},
    {"slug": "evn", "name": "EVN", "category": "government", "color": "#f9a825",
     "keywords": ["evn", "evnhcmc", "evnhanoi", "tiendien", "dienluc"],
     "domains": ["evn.com.vn", "evnhcmc.vn", "evnhanoi.vn", "cskh.evnspc.vn", "evnspc.vn", "evncpc.vn", "evnnpc.vn"],
     "apps": [("com.evn.cskh.vn", "EVN CSKH"), ("com.evnhcmc.evnmobileapp", "EVNHCMC")]},
    # ---- Ví & ngân hàng ----
    {"slug": "momo", "name": "MoMo", "category": "ewallet", "color": "#a50064",
     "keywords": ["momo", "mservice"],
     "domains": ["momo.vn", "mservice.com.vn", "momocdn.net", "mservice.io"],
     "apps": [("com.mservice.momotransfer", "MoMo")]},
    {"slug": "zalopay", "name": "ZaloPay", "category": "ewallet", "color": "#0068ff",
     "keywords": ["zalopay", "zlpay"],
     "domains": ["zalopay.vn", "zalo.me", "zalo.vn", "zaloapp.com"],
     "apps": [("vn.com.vng.zalopay", "Zalopay")]},
    {"slug": "vnpay", "name": "VNPay", "category": "ewallet", "color": "#005baa",
     "keywords": ["vnpay", "vnpayqr"],
     "domains": ["vnpay.vn", "vnpayqr.vn"],
     "apps": [("vnpay.smartacccount", "Ứng dụng VNPAY")]},
    {"slug": "vietcombank", "name": "Vietcombank", "category": "bank", "color": "#00703c",
     "keywords": ["vietcombank", "vcb", "vcbdigibank", "vcbonline"],
     "domains": ["vietcombank.com.vn", "vcbdigibank.vietcombank.com.vn"],
     "apps": [("com.VCB", "VCB Digibank")]},
    {"slug": "techcombank", "name": "Techcombank", "category": "bank", "color": "#e21b23",
     "keywords": ["techcombank", "tcb"],
     "domains": ["techcombank.com", "techcombank.com.vn"],
     "apps": [("vn.com.techcombank.bb.app", "Techcombank Mobile")]},
    {"slug": "mbbank", "name": "MB Bank", "category": "bank", "color": "#1e3a8a",
     "keywords": ["mbbank", "mbank", "mbbankvn"],
     "domains": ["mbbank.com.vn"],
     "apps": [("com.mbmobile", "MB Bank")]},
    {"slug": "bidv", "name": "BIDV", "category": "bank", "color": "#006b68",
     "keywords": ["bidv", "smartbanking"],
     "domains": ["bidv.com.vn", "bidv.vn"],
     "apps": [("com.vnpay.bidv", "BIDV SmartBanking")]},
    {"slug": "vietinbank", "name": "VietinBank", "category": "bank", "color": "#0a4d8c",
     "keywords": ["vietinbank", "ipay", "vietin"],
     "domains": ["vietinbank.vn", "vietinbank.com.vn"],
     "apps": [("com.vietinbank.ipay", "VietinBank iPay")]},
    {"slug": "agribank", "name": "Agribank", "category": "bank", "color": "#ae1c3f",
     "keywords": ["agribank", "agri"],
     "domains": ["agribank.com.vn"],
     "apps": [("com.vnpay.Agribank3g", "Agribank Plus")]},
    {"slug": "tpbank", "name": "TPBank", "category": "bank", "color": "#5c2d91",
     "keywords": ["tpbank", "tpb", "ebanktpb"],
     "domains": ["tpb.vn", "tpbank.vn", "tpbank.com.vn"],
     "apps": [("com.tpb.mb.gprsandroid", "TPBank Mobile")]},
]

# Tên gói app tài chính VN để nhận diện "danh sách mục tiêu" trong APK.
# Lấy từ BRANDS + các app phổ biến khác; trạng thái xác minh lưu trong DB (official_apps).
EXTRA_FINANCIAL_PACKAGES: dict[str, str] = {
    "com.sacombank.ewallet": "Sacombank Pay",
    "mobile.acb.com.vn": "ACB ONE",
    "com.vnpay.vpbankonline": "VPBank NEO",
    "vn.shb.saha.mbanking": "SHB SAHA",
    "com.vnpay.hdbank": "HDBank",
    "vn.com.ocb.awe": "OCB OMNI",
    "com.vib.myvib2": "MyVIB",
    "vn.com.msb.smartBanking": "MSB mBank",
    "vn.com.seabank.mb1": "SeAMobile",
    "vn.com.lpbank.digibank": "LPBank Plus",
    "com.bplus.vtpay": "Viettel Money",
}

# Kết quả đối chiếu Google Play ngày 2026-12-02: mọi package trong file này trả HTTP 200,
# tên app + nhà phát triển khớp (vd com.mservice.momotransfer → "M_SERVICE JSC").
PLAY_VERIFIED_ON = "2026-12-02"
