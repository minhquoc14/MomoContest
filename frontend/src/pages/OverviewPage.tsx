import React, { useEffect, useState } from "react";
import { api, type DataOrigin, type OverviewResponse } from "../api";

interface Props {
  origin?: DataOrigin;
  onNavigate: (tab: "domains" | "apks" | "campaigns" | "cases") => void;
}

export function OverviewPage({ origin, onNavigate }: Props) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [testDomain, setTestDomain] = useState("vssid-capnhat-bhxh.cc");
  const [scoring, setScoring] = useState(false);
  const [scoreRes, setScoreRes] = useState<Awaited<ReturnType<typeof api.scoreDomain>> | null>(null);
  const [scoreErr, setScoreErr] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    api.overview(origin).then(setData).catch((e: Error) => setError(e.message));
  }, [origin]);

  async function handleScore(e: React.FormEvent) {
    e.preventDefault();
    if (!testDomain.trim()) return;
    setScoring(true);
    setScoreErr(null);
    try {
      setScoreRes(await api.scoreDomain(testDomain.trim()));
    } catch (err) {
      setScoreErr(err instanceof Error ? err.message : "Không chấm điểm được tên miền.");
    } finally {
      setScoring(false);
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      <div className="kpi-grid">
        <div className="card" style={{ cursor: "pointer" }} onClick={() => onNavigate("domains")}>
          <div className="kpi-label">Tên miền theo dõi</div>
          <div className="kpi-value">{data ? data.totals.domains : "—"}</div>
          <div className="kpi-sub">
            Xác nhận giả mạo: {data ? data.domains_by_verdict.CONFIRMED_PHISHING || 0 : "—"}
          </div>
        </div>
        <div className="card" style={{ cursor: "pointer" }} onClick={() => onNavigate("apks")}>
          <div className="kpi-label">Tệp APK đã phân tích</div>
          <div className="kpi-value">{data ? data.totals.apks : "—"}</div>
          <div className="kpi-sub">
            Mức CRITICAL: {data ? data.apks_by_severity.CRITICAL || 0 : "—"}
          </div>
        </div>
        <div className="card" style={{ cursor: "pointer" }} onClick={() => onNavigate("campaigns")}>
          <div className="kpi-label">Chiến dịch đã gom</div>
          <div className="kpi-value">{data ? data.totals.campaigns : "—"}</div>
          <div className="kpi-sub">Liên kết theo hạ tầng &amp; APK dùng chung</div>
        </div>
        <div className="card" style={{ cursor: "pointer" }} onClick={() => onNavigate("cases")}>
          <div className="kpi-label">Vụ việc chờ duyệt</div>
          <div className="kpi-value">{data ? data.totals.pending_cases : "—"}</div>
          <div className="kpi-sub">Con người xác nhận trước khi gửi gỡ bỏ</div>
        </div>
      </div>

      <div className="split-grid">
        <div className="card">
          <div className="card-head">
            <h2>Chấm điểm tên miền nghi vấn tức thì (Tầng 2)</h2>
            <span className="badge badge-accent">Không dùng AI · Xác định 100%</span>
          </div>
          <p style={{ marginTop: 0, color: "var(--color-ink-muted)" }}>
            Nhập bất kỳ tên miền nào (ví dụ <code className="mono">vssid-capnhat.cc</code>,{" "}
            <code className="mono">momo-hoantien.xyz</code> hoặc <code className="mono">momo.vn</code>) để kiểm tra bộ lọc lookalike &amp; danh sách trắng trực tiếp.
          </p>
          <form onSubmit={handleScore} className="form-row">
            <input
              className="input mono"
              style={{ flex: 1, minWidth: 220 }}
              value={testDomain}
              onChange={(e) => setTestDomain(e.target.value)}
              placeholder="Nhập tên miền cần kiểm tra..."
              aria-label="Tên miền cần chấm điểm"
            />
            <button className="btn btn-primary" type="submit" disabled={scoring}>
              {scoring ? "Đang chấm..." : "Chấm điểm ngay"}
            </button>
          </form>

          {scoreErr && <div className="alert alert-error" style={{ marginTop: 12 }}>{scoreErr}</div>}

          {scoreRes && (
            <div className="evidence-item" style={{ marginTop: 14 }}>
              <dl className="detail-kv">
                <dt>Tên miền (defang)</dt>
                <dd className="mono">{scoreRes.defanged}</dd>
                <dt>Điểm lookalike</dt>
                <dd>
                  <strong>{scoreRes.lookalike_score.toFixed(2)}</strong>{" "}
                  {scoreRes.whitelisted ? (
                    <span className="badge badge-low">Chính chủ (Whitelist)</span>
                  ) : scoreRes.lookalike_score >= 0.5 ? (
                    <span className="badge badge-critical">Vượt ngưỡng ứng viên (≥ 0.50)</span>
                  ) : (
                    <span className="badge">Dưới ngưỡng lọc</span>
                  )}
                </dd>
                <dt>Thương hiệu nghi nhái</dt>
                <dd>{scoreRes.suspected_brand || "Không khớp thương hiệu nào"}</dd>
                <dt>Giải thích luật</dt>
                <dd>{scoreRes.filtering_explanation || "—"}</dd>
              </dl>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-head">
            <h2>Trạng thái luồng thu thập &amp; AI</h2>
          </div>
          <dl className="detail-kv">
            <dt>Nhà cung cấp AI</dt>
            <dd>
              <span className="mono">{data?.ai.provider || "—"}</span> /{" "}
              <span className="mono">{data?.ai.model || "—"}</span>{" "}
              {data?.ai.configured ? (
                <span className="badge badge-low">Đã cấu hình key</span>
              ) : (
                <span className="badge badge-medium">Chế độ stub (chưa đặt API key)</span>
              )}
            </dd>
            <dt>CT Listener</dt>
            <dd>
              {data?.ct_listener.heartbeat?.ts
                ? `Hoạt động (${data.ct_listener.heartbeat.certs_last_minute ?? 0} chứng chỉ/phút)`
                : "Chưa bật tiến trình nghe trực tiếp"}
            </dd>
            <dt>Chứng chỉ hôm nay</dt>
            <dd>{data?.ct_listener.today?.certs?.toLocaleString("vi-VN") ?? "—"}</dd>
            <dt>Ứng viên hôm nay</dt>
            <dd>{data?.ct_listener.today?.candidates?.toLocaleString("vi-VN") ?? "—"}</dd>
          </dl>
        </div>
      </div>
    </>
  );
}
