import React, { useEffect, useState } from "react";
import { api, type DataOrigin, type DomainDetail, type DomainItem } from "../api";
import { OriginBadge, SeverityBadge, VerdictBadge } from "../components/Badges";

interface Props {
  origin?: DataOrigin;
  canWrite: boolean;
}

export function DomainsPage({ origin, canWrite }: Props) {
  const [items, setItems] = useState<DomainItem[]>([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [verdict, setVerdict] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<DomainDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [manualDomain, setManualDomain] = useState("");
  const [addingManual, setAddingManual] = useState(false);

  const [scanProfile, setScanProfile] = useState<"android" | "desktop">("android");
  const [scanning, setScanning] = useState(false);
  const [scanNote, setScanNote] = useState<string | null>(null);

  async function load() {
    setError(null);
    try {
      const res = await api.listDomains({ origin, q: q || undefined, verdict: verdict || undefined, limit: 100 });
      setItems(res.items);
      setTotal(res.total);
      if (res.items.length > 0 && !res.items.some((x) => x.id === selectedId)) {
        setSelectedId(res.items[0].id);
      } else if (res.items.length === 0) {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Không tải được danh sách tên miền.");
    }
  }

  useEffect(() => {
    void load();
  }, [origin, verdict]);

  useEffect(() => {
    if (!selectedId) return;
    setScanNote(null);
    api.getDomain(selectedId).then(setDetail).catch((e: Error) => setError(e.message));
  }, [selectedId]);

  async function handleAddManual(e: React.FormEvent) {
    e.preventDefault();
    if (!manualDomain.trim()) return;
    setAddingManual(true);
    setError(null);
    try {
      const created = await api.addManualDomain(manualDomain.trim(), origin || "LIVE");
      setManualDomain("");
      await load();
      setSelectedId(created.id);
      setDetail(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không thêm được tên miền.");
    } finally {
      setAddingManual(false);
    }
  }

  async function handleCollectAnalyze() {
    if (!detail) return;
    setScanning(true);
    setError(null);
    setScanNote(null);
    try {
      const res = await api.collectAnalyzeDomain(detail.id, scanProfile, true);
      setDetail(res.domain);
      setScanNote(
        res.scan.ai_note ||
          `Thu thập & phân tích xong: trạng thái ${res.scan.site_status}, kết luận ${res.scan.verdict || "chưa có"}, phát hiện ${res.scan.apk_links_found} link APK.`
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Thu thập & đánh giá Tầng 3–4 thất bại.");
    } finally {
      setScanning(false);
    }
  }

  async function markStatus(id: number, nextStatus: string) {
    try {
      await api.updateDomainStatus(id, nextStatus, "Cập nhật từ giao diện giám sát");
      await load();
      const updated = await api.getDomain(id);
      setDetail(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Không cập nhật được trạng thái.");
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: "var(--space-3)" }}>
        <form
          className="form-row"
          onSubmit={(e) => {
            e.preventDefault();
            void load();
          }}
        >
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 200 }}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Tìm tên miền (vd: vssid, momo, thue...)"
            aria-label="Tìm tên miền"
          />
          <select
            className="select input-inline"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
            aria-label="Lọc theo kết luận"
          >
            <option value="">Tất cả kết luận</option>
            <option value="CONFIRMED_PHISHING">Xác nhận giả mạo</option>
            <option value="SUSPICIOUS">Đáng ngờ</option>
            <option value="CLEAN">Sạch</option>
            <option value="UNKNOWN">Chưa đủ dữ liệu</option>
          </select>
          <button className="btn btn-primary" type="submit">Lọc danh sách</button>
          <span className="badge" style={{ marginLeft: "auto" }}>Tổng: {total}</span>
        </form>

        {canWrite && (
          <form onSubmit={handleAddManual} className="form-row" style={{ borderTop: "1px solid var(--color-border)", paddingTop: "var(--space-3)" }}>
            <input
              className="input mono"
              style={{ flex: 1, minWidth: 200 }}
              value={manualDomain}
              onChange={(e) => setManualDomain(e.target.value)}
              placeholder="Thêm tên miền thủ công để quét trực tiếp (vd: example.com)"
              aria-label="Thêm tên miền thủ công"
            />
            <button className="btn" type="submit" disabled={addingManual}>
              {addingManual ? "Đang thêm..." : "Thêm tên miền"}
            </button>
          </form>
        )}
      </div>

      <div className="split-grid">
        <div className="card" style={{ padding: 0 }}>
          {items.length === 0 ? (
            <div style={{ padding: "var(--space-5)" }}>
              <div className="empty-state">
                Chưa có tên miền khớp bộ lọc. Bật <code className="mono">ct-listener</code> hoặc đổi bộ lọc nguồn dữ liệu.
              </div>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Tên miền (defang)</th>
                    <th>Thương hiệu</th>
                    <th>Lookalike</th>
                    <th>Kết luận</th>
                    <th>Nguồn</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((d) => (
                    <tr
                      key={d.id}
                      className={selectedId === d.id ? "selected" : ""}
                      onClick={() => setSelectedId(d.id)}
                    >
                      <td className="mono" style={{ fontWeight: 600 }}>{d.defanged}</td>
                      <td>{d.suspected_brand || "—"}</td>
                      <td className="mono">{d.lookalike_score.toFixed(2)}</td>
                      <td><VerdictBadge verdict={d.verdict} /></td>
                      <td><OriginBadge origin={d.data_origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          {!detail ? (
            <div className="empty-state">Chọn một tên miền ở bảng bên trái để xem bằng chứng hoặc chạy quét Tầng 3–4.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-4)" }}>
              <div className="card-head" style={{ marginBottom: 0 }}>
                <h2 className="mono">{detail.defanged}</h2>
                <div className="form-row">
                  <SeverityBadge level={detail.risk_level} />
                  <OriginBadge origin={detail.data_origin} />
                </div>
              </div>

              {canWrite && (
                <div className="evidence-item">
                  <div className="form-row" style={{ justifyContent: "space-between" }}>
                    <div className="form-row">
                      <select
                        className="select input-inline"
                        value={scanProfile}
                        onChange={(e) => setScanProfile(e.target.value as "android" | "desktop")}
                        aria-label="Hồ sơ trình duyệt thu thập"
                        disabled={scanning}
                      >
                        <option value="android">Giả lập Android</option>
                        <option value="desktop">Trình duyệt Desktop</option>
                      </select>
                      <button
                        className="btn btn-primary"
                        onClick={handleCollectAnalyze}
                        disabled={scanning}
                      >
                        {scanning ? "Đang quét T3–4..." : "Thu thập & Đánh giá (T3–4)"}
                      </button>
                    </div>
                  </div>
                  {scanNote && (
                    <div className="alert alert-info" style={{ marginTop: 10 }}>
                      {scanNote}
                    </div>
                  )}
                </div>
              )}

              <dl className="detail-kv">
                <dt>Thương hiệu nghi nhái</dt>
                <dd>{detail.suspected_brand || "—"}</dd>
                <dt>Trạng thái trang</dt>
                <dd>{detail.site_status} · Trạng thái xử lý: {detail.status}</dd>
                <dt>Điểm lookalike / rủi ro</dt>
                <dd className="mono">
                  {detail.lookalike_score.toFixed(2)} / {detail.risk_score !== null ? detail.risk_score.toFixed(2) : "—"}
                </dd>
                <dt>Giải thích Tầng 2</dt>
                <dd>{String(detail.scoring?.filtering_explanation || "—")}</dd>
              </dl>

              {detail.latest_snapshot && (
                <div>
                  <h3 style={{ fontSize: 13, marginBottom: 8 }}>Hạ tầng thu thập (Tầng 3)</h3>
                  <dl className="detail-kv">
                    <dt>Tiêu đề trang</dt>
                    <dd>{detail.latest_snapshot.title || "—"}</dd>
                    <dt>HTTP / Trạng thái</dt>
                    <dd className="mono">
                      {detail.latest_snapshot.http_status ?? "—"} · {detail.latest_snapshot.site_status}
                      {detail.latest_snapshot.error ? ` (${detail.latest_snapshot.error})` : ""}
                    </dd>
                    <dt>IP / ASN</dt>
                    <dd className="mono">
                      {(detail.latest_snapshot.infra?.ips || []).join(", ") || "—"}
                      {detail.latest_snapshot.infra?.asn?.as_name ? ` (${detail.latest_snapshot.infra.asn.as_name})` : ""}
                    </dd>
                    <dt>Nameservers</dt>
                    <dd className="mono">{(detail.latest_snapshot.infra?.nameservers || []).join(", ") || "—"}</dd>
                    <dt>Link APK phát hiện</dt>
                    <dd className="mono">
                      {detail.latest_snapshot.apk_links.length > 0
                        ? detail.latest_snapshot.apk_links.map((a) => a.url).join(", ")
                        : "Không thấy"}
                    </dd>
                  </dl>
                  {detail.latest_snapshot.has_screenshot && (
                    <figure style={{ margin: "12px 0 0", border: "1px solid var(--color-border)", borderRadius: "var(--radius-sm)", overflow: "hidden" }}>
                      <img
                        src={api.screenshotUrl(detail.id, detail.latest_snapshot.id)}
                        alt={`Ảnh chụp màn hình trang ${detail.defanged}`}
                        style={{ display: "block", width: "100%", height: "auto" }}
                      />
                    </figure>
                  )}
                </div>
              )}

              {detail.latest_analysis && (
                <div>
                  <h3 style={{ fontSize: 13, marginBottom: 8 }}>Bằng chứng đã kiểm chứng (Tầng 4)</h3>
                  <p style={{ margin: "0 0 8px", color: "var(--color-ink-secondary)" }}>
                    {detail.latest_analysis.validated_output?.summary_vi || "—"}
                  </p>
                  <ul className="evidence-list">
                    {(detail.latest_analysis.validated_output?.phishing_indicators || []).map((ind, idx) => (
                      <li key={idx} className="evidence-item">
                        <div style={{ fontWeight: 600 }}>{ind.indicator}</div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--color-ink-muted)", marginTop: 4 }}>
                          [{ind.evidence_type}] &ldquo;{ind.quote}&rdquo;
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {canWrite && (
                <div className="form-row">
                  <button className="btn" onClick={() => markStatus(detail.id, "WHITELISTED")}>
                    Đưa vào Whitelist
                  </button>
                  <button className="btn btn-primary" onClick={() => markStatus(detail.id, "CANDIDATE")}>
                    Đặt lại Ứng viên
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
