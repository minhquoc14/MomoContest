import React, { useEffect, useState } from "react";
import { api, type CaseDetail, type CaseItem, type DataOrigin } from "../api";
import { CaseStatusBadge, OriginBadge } from "../components/Badges";

interface Props {
  origin?: DataOrigin;
  canWrite: boolean;
}

export function CasesPage({ origin, canWrite }: Props) {
  const [items, setItems] = useState<CaseItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<CaseDetail | null>(null);
  const [notes, setNotes] = useState("");
  const [reportKind, setReportKind] = useState("tinnhiemmang");
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [newTitle, setNewTitle] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    try {
      const res = await api.listCases(origin);
      setItems(res.items);
      if (res.items.length > 0 && !res.items.some((x) => x.id === selectedId)) {
        setSelectedId(res.items[0].id);
      } else if (res.items.length === 0) {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Không tải được danh sách vụ việc.");
    }
  }

  useEffect(() => {
    void load();
  }, [origin]);

  useEffect(() => {
    if (!selectedId) return;
    api.getCase(selectedId).then((d) => {
      setDetail(d);
      setNotes(d.reviewer_notes || "");
    }).catch((e: Error) => setError(e.message));
  }, [selectedId]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setError(null);
    try {
      const created = await api.createCase({
        title: newTitle.trim(),
        priority_score: 0.8,
        origin: origin || "DEMO",
      });
      setNewTitle("");
      await load();
      setSelectedId(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không tạo được vụ việc mới.");
    }
  }

  async function handleDecision(status: string) {
    if (!detail) return;
    setError(null);
    try {
      await api.decideCase(detail.id, status, notes);
      await load();
      setDetail(await api.getCase(detail.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không cập nhật được quyết định.");
    }
  }

  async function handleGenerateReport() {
    if (!detail) return;
    setError(null);
    try {
      await api.generateReport(detail.id, reportKind);
      setDetail(await api.getCase(detail.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không sinh được dự thảo báo cáo.");
    }
  }

  async function copyMarkdown(id: number, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      /* trình duyệt không cho clipboard */
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      {canWrite && (
        <div className="card">
          <form onSubmit={handleCreate} className="form-row">
            <input
              className="input"
              style={{ flex: 1, minWidth: 220 }}
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Tạo vụ việc cần con người xem xét (vd: Trang giả VssID phát tán APK...)"
              aria-label="Tiêu đề vụ việc mới"
            />
            <button className="btn btn-primary" type="submit">Mở vụ việc mới</button>
          </form>
        </div>
      )}

      <div className="split-grid">
        <div className="card" style={{ padding: 0 }}>
          {items.length === 0 ? (
            <div style={{ padding: "var(--space-5)" }}>
              <div className="empty-state">Chưa có vụ việc nào. Tạo vụ việc mới ở trên để kiểm thử luồng duyệt.</div>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Vụ việc</th>
                    <th>Trạng thái</th>
                    <th>Ưu tiên</th>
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
                      <td style={{ fontWeight: 600 }}>{c.title}</td>
                      <td><CaseStatusBadge status={c.status} /></td>
                      <td className="mono">{c.priority_score.toFixed(2)}</td>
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
            <div className="empty-state">Chọn một vụ việc bên trái để duyệt bằng chứng và xuất dự thảo báo cáo gỡ bỏ.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-4)" }}>
              <div className="card-head" style={{ marginBottom: 0 }}>
                <h2>#{detail.id} · {detail.title}</h2>
                <CaseStatusBadge status={detail.status} />
              </div>

              {detail.evidence.length > 0 && (
                <div>
                  <h3 style={{ fontSize: 13, marginBottom: 6 }}>Bằng chứng đính kèm</h3>
                  <ul className="evidence-list">
                    {detail.evidence.map((ev) => (
                      <li key={ev.id} className="evidence-item">
                        <span className="badge badge-accent" style={{ marginRight: 8 }}>{ev.kind}</span>
                        {ev.summary}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {canWrite && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2)" }}>
                  <label style={{ fontSize: 12, fontWeight: 600, color: "var(--color-ink-secondary)" }}>
                    Ghi chú của chuyên viên (Human-in-the-loop)
                  </label>
                  <textarea
                    className="textarea"
                    rows={2}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Ghi lý do phê duyệt hoặc từ chối..."
                  />
                  <div className="form-row">
                    <button className="btn btn-primary" onClick={() => handleDecision("APPROVED")}>Phê duyệt</button>
                    <button className="btn btn-danger" onClick={() => handleDecision("REJECTED")}>Từ chối</button>
                    <button className="btn" onClick={() => handleDecision("SUBMITTED")}>Đánh dấu đã gửi gỡ</button>
                    <button className="btn" onClick={() => handleDecision("RESOLVED")}>Đã gỡ xong</button>
                  </div>
                </div>
              )}

              {canWrite && (
                <div style={{ borderTop: "1px solid var(--color-border)", paddingTop: "var(--space-3)" }}>
                  <h3 style={{ fontSize: 13, marginBottom: 8 }}>
                    Sinh dự thảo báo cáo gỡ bỏ (không bao giờ tự gửi ra ngoài)
                  </h3>
                  <div className="form-row">
                    <select
                      className="select input-inline"
                      value={reportKind}
                      onChange={(e) => setReportKind(e.target.value)}
                      aria-label="Loại báo cáo gỡ bỏ"
                    >
                      <option value="tinnhiemmang">Tín nhiệm mạng (NCSC / VNCERT)</option>
                      <option value="registrar">Nhà đăng ký tên miền (Registrar)</option>
                      <option value="hosting">Nhà cung cấp Hosting / VPS</option>
                      <option value="bank_ioc">Chia sẻ IOC ngân hàng / ví</option>
                      <option value="technical">Báo cáo kỹ thuật nội bộ</option>
                    </select>
                    <button className="btn" onClick={handleGenerateReport}>Tạo dự thảo Markdown</button>
                  </div>
                </div>
              )}

              {detail.reports.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-3)" }}>
                  <h3 style={{ fontSize: 13 }}>Dự thảo báo cáo đã tạo ({detail.reports.length})</h3>
                  {detail.reports.map((r) => (
                    <div key={r.id} className="evidence-item">
                      <div className="form-row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                        <strong>{r.title}</strong>
                        <button className="btn" onClick={() => copyMarkdown(r.id, r.content_md)}>
                          {copiedId === r.id ? "Đã chép Markdown" : "Chép Markdown"}
                        </button>
                      </div>
                      <pre className="code-block">{r.content_md}</pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
