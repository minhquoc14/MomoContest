import React, { useEffect, useState } from "react";
import { api, type CampaignDetail, type CampaignItem, type DataOrigin } from "../api";
import { OriginBadge } from "../components/Badges";
import { CampaignGraph } from "../components/CampaignGraph";

interface Props {
  origin?: DataOrigin;
  canWrite: boolean;
}

export function CampaignsPage({ origin, canWrite }: Props) {
  const [items, setItems] = useState<CampaignItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<CampaignDetail | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    try {
      const res = await api.listCampaigns(origin);
      setItems(res.items);
      if (res.items.length > 0 && !res.items.some((x) => x.id === selectedId)) {
        setSelectedId(res.items[0].id);
      } else if (res.items.length === 0) {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Không tải được danh sách chiến dịch.");
    }
  }

  useEffect(() => {
    void load();
  }, [origin]);

  useEffect(() => {
    if (!selectedId) return;
    api.getCampaign(selectedId).then(setDetail).catch((e: Error) => setError(e.message));
  }, [selectedId]);

  async function handleCorrelate() {
    setRunning(true);
    setError(null);
    try {
      const res = await api.correlateCampaigns(origin || "DEMO", false);
      await load();
      if (res.items.length > 0) setSelectedId(res.items[0].id);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Chạy gom cụm Tầng 7 thất bại.");
    } finally {
      setRunning(false);
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        <div className="card-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>Đồ thị hạ tầng &amp; Gom chiến dịch (Tầng 7)</h2>
            <p style={{ margin: "2px 0 0", fontSize: 13, color: "var(--color-ink-muted)" }}>
              Tách biệt rõ cụm có hạ tầng dùng chung (APK, chứng chỉ ký, IP ngoài CDN, C2, SimHash) với cụm chỉ trùng mẫu tên miền.
            </p>
          </div>
          {canWrite && (
            <button className="btn btn-primary" onClick={handleCorrelate} disabled={running}>
              {running ? "Đang dựng đồ thị..." : "Chạy gom cụm Tầng 7"}
            </button>
          )}
        </div>
      </div>

      <div className="split-grid">
        <div className="card" style={{ padding: 0 }}>
          {items.length === 0 ? (
            <div style={{ padding: "var(--space-5)" }}>
              <div className="empty-state">
                Chưa có chiến dịch nào cho bộ lọc hiện tại. Nhấn &ldquo;Chạy gom cụm Tầng 7&rdquo; để dựng đồ thị.
              </div>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Chiến dịch</th>
                    <th>Tên miền</th>
                    <th>Bằng chứng</th>
                    <th>Nguồn</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((c) => (
                    <tr
                      key={c.id}
                      className={selectedId === c.id ? "selected" : ""}
                      onClick={() => setSelectedId(c.id)}
                    >
                      <td>
                        <div style={{ fontWeight: 600 }}>{c.name}</div>
                        <div style={{ fontSize: 12, color: "var(--color-ink-muted)" }}>
                          {(c.stats?.shared_features || []).join(", ") || "—"}
                        </div>
                      </td>
                      <td className="mono">{c.stats?.domain_count ?? "—"}</td>
                      <td>
                        {c.stats?.infra_backed ? (
                          <span className="badge badge-critical">Hạ tầng chung</span>
                        ) : (
                          <span className="badge badge-medium">Mẫu tên miền</span>
                        )}
                      </td>
                      <td><OriginBadge origin={c.data_origin} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          {!detail ? (
            <div className="empty-state">Chọn một chiến dịch bên trái để xem đồ thị hạ tầng và gợi ý từ khoá pivot.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-4)" }}>
              <div>
                <h2 style={{ fontSize: 16 }}>{detail.name}</h2>
                <p style={{ margin: "4px 0 0", color: "var(--color-ink-secondary)" }}>{detail.summary || "—"}</p>
              </div>

              <CampaignGraph nodes={detail.graph.nodes} edges={detail.graph.edges} />

              {detail.pivot_suggestions.length > 0 && (
                <div>
                  <h3 style={{ fontSize: 13, marginBottom: 6 }}>Gợi ý từ khoá truy tiếp vào CT logs (Pivot)</h3>
                  <div className="form-row">
                    {detail.pivot_suggestions.map((p) => (
                      <span key={p} className="badge badge-accent mono">{p}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
