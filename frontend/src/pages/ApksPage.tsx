import React, { useEffect, useState } from "react";
import { api, type ApkDetail, type ApkItem, type DataOrigin } from "../api";
import { OriginBadge, SeverityBadge, VerifyBadge } from "../components/Badges";

interface Props {
  origin?: DataOrigin;
  canWrite: boolean;
}

export function ApksPage({ origin, canWrite }: Props) {
  const [items, setItems] = useState<ApkItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<ApkDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [uploading, setUploading] = useState(false);
  const [apkUrl, setApkUrl] = useState("");
  const [useAi, setUseAi] = useState(false);

  async function load() {
    setError(null);
    try {
      const res = await api.listApks({ origin, limit: 100 });
      setItems(res.items);
      if (res.items.length > 0 && !res.items.some((x) => x.id === selectedId)) {
        setSelectedId(res.items[0].id);
      } else if (res.items.length === 0) {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Không tải được danh sách APK.");
    }
  }

  useEffect(() => {
    void load();
  }, [origin]);

  useEffect(() => {
    if (!selectedId) return;
    api.getApk(selectedId).then(setDetail).catch((e: Error) => setError(e.message));
  }, [selectedId]);

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const created = await api.uploadApk(file, origin || "LIVE", useAi);
      await load();
      setSelectedId(created.id);
      setDetail(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Phân tích tệp APK thất bại.");
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  }

  async function handleUrlSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!apkUrl.trim()) return;
    setUploading(true);
    setError(null);
    try {
      const created = await api.analyzeApkUrl(apkUrl.trim(), origin || "LIVE", useAi);
      setApkUrl("");
      await load();
      setSelectedId(created.id);
      setDetail(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không tải được APK từ URL.");
    } finally {
      setUploading(false);
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      {canWrite && (
        <div className="card">
          <div className="card-head">
            <h2>Phân tích tĩnh APK mới (Tầng 5–6 · Không bao giờ chạy mã)</h2>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13 }}>
              <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} />
              Bật AI tóm tắt (cần API key)
            </label>
          </div>
          <div className="form-row">
            <label className="btn btn-primary" style={{ cursor: uploading ? "not-allowed" : "pointer" }}>
              {uploading ? "Đang phân tích..." : "Chọn tệp .apk để phân tích"}
              <input
                type="file"
                accept=".apk"
                disabled={uploading}
                onChange={handleFileUpload}
                style={{ display: "none" }}
              />
            </label>
            <form onSubmit={handleUrlSubmit} className="form-row" style={{ flex: 1 }}>
              <input
                className="input mono"
                style={{ flex: 1, minWidth: 220 }}
                value={apkUrl}
                onChange={(e) => setApkUrl(e.target.value)}
                placeholder="Hoặc dán URL tải .apk (mọi redirect qua lớp chặn SSRF netguard)"
                aria-label="URL tệp APK"
              />
              <button className="btn" type="submit" disabled={uploading}>
                Tải &amp; Phân tích URL
              </button>
            </form>
          </div>
        </div>
      )}

      <div className="split-grid">
        <div className="card" style={{ padding: 0 }}>
          {items.length === 0 ? (
            <div style={{ padding: "var(--space-5)" }}>
              <div className="empty-state">
                Chưa có tệp APK nào. Chọn một tệp <code className="mono">.apk</code> ở trên để phân tích tĩnh ngay.
              </div>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Ứng dụng / Gói</th>
                    <th>Mức độ</th>
                    <th>SHA-256</th>
                    <th>Nguồn</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((a) => (
                    <tr
                      key={a.id}
                      className={selectedId === a.id ? "selected" : ""}
                      onClick={() => setSelectedId(a.id)}
                    >
                      <td>
                        <div style={{ fontWeight: 600 }}>{a.app_name || "Không rõ tên"}</div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--color-ink-muted)" }}>
                          {a.package_name || "—"}
                        </div>
                      </td>
                      <td><SeverityBadge level={a.severity} /></td>
                      <td className="mono" style={{ fontSize: 12 }}>{a.sha256.slice(0, 12)}…</td>
                      <td><OriginBadge origin={a.data_origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          {!detail ? (
            <div className="empty-state">Chọn một tệp APK bên trái để xem quyền nguy hiểm và bằng chứng hành vi.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-4)" }}>
              <div className="card-head" style={{ marginBottom: 0 }}>
                <div>
                  <h2>{detail.app_name || detail.package_name || "APK"}</h2>
                  <div className="mono" style={{ fontSize: 12, color: "var(--color-ink-muted)" }}>
                    {detail.package_name} · v{detail.version_name || "?"}
                  </div>
                </div>
                <SeverityBadge level={detail.severity} />
              </div>

              {detail.verdict?.report?.plain_vietnamese && (
                <div className="alert alert-info">
                  <strong>Cảnh báo tiếng Việt dễ hiểu:</strong> {detail.verdict.report.plain_vietnamese}
                </div>
              )}

              <dl className="detail-kv">
                <dt>SHA-256</dt>
                <dd className="mono" style={{ fontSize: 12 }}>{detail.sha256}</dd>
                <dt>Chữ ký số</dt>
                <dd className="mono" style={{ fontSize: 12 }}>{detail.signing_cert_sha256 || "—"}</dd>
                <dt>Đối chiếu chính chủ</dt>
                <dd>{detail.static_profile?.official_check?.note || "Không khớp dấu hiệu giả danh"}</dd>
                <dt>App tài chính nhắm tới</dt>
                <dd>
                  {Object.values(detail.static_profile?.targeted_apps || {}).length > 0
                    ? Object.values(detail.static_profile.targeted_apps || {}).join(", ")
                    : "Không thấy"}
                </dd>
              </dl>

              <div>
                <h3 style={{ fontSize: 13, marginBottom: 8 }}>
                  Hành vi đã xác minh bằng luật tất định ({detail.behaviors.length})
                </h3>
                {detail.behaviors.length === 0 ? (
                  <div className="empty-state" style={{ padding: "var(--space-4)" }}>
                    Chưa phát hiện hành vi nguy hiểm nào khớp 10 luật xác minh tĩnh.
                  </div>
                ) : (
                  <ul className="evidence-list">
                    {detail.behaviors.map((b) => (
                      <li key={b.id} className="evidence-item">
                        <div className="form-row" style={{ justifyContent: "space-between" }}>
                          <strong>{b.hypothesis}</strong>
                          <VerifyBadge status={b.verification_status} />
                        </div>
                        {b.evidence.length > 0 && (
                          <ul style={{ margin: "6px 0 0 18px", padding: 0, fontSize: 12 }} className="mono">
                            {b.evidence.map((ev, i) => <li key={i}>{ev}</li>)}
                          </ul>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h3 style={{ fontSize: 13, marginBottom: 8 }}>
                  Quyền nguy hiểm ({detail.permissions.filter((p) => p.dangerous).length})
                </h3>
                <div className="form-row">
                  {detail.permissions.filter((p) => p.dangerous).map((p) => (
                    <span key={p.permission} className="badge badge-high" title={p.permission}>
                      {p.description_vi || p.permission.replace("android.permission.", "")}
                    </span>
                  ))}
                  {detail.permissions.filter((p) => p.dangerous).length === 0 && (
                    <span style={{ color: "var(--color-ink-muted)", fontSize: 13 }}>Không có quyền nhạy cảm.</span>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
