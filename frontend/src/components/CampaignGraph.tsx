/** Signature element: Đồ thị hạ tầng tương tác SVG tất định (không dùng Math.random). */
import React, { useMemo, useState } from "react";
import type { GraphEdge, GraphNode } from "../api";

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const NODE_COLORS: Record<string, string> = {
  domain: "var(--graph-domain)",
  apk: "var(--graph-apk)",
  ip: "var(--graph-ip)",
  c2: "var(--graph-c2)",
  cert: "var(--graph-cert)",
};

const EDGE_COLORS: Record<string, string> = {
  STRONG: "var(--graph-edge-strong)",
  MEDIUM: "var(--graph-edge-medium)",
  WEAK: "var(--graph-edge-weak)",
};

function shortLabel(node: GraphNode): string {
  const s = node.label;
  if (s.length <= 24) return s;
  return `${s.slice(0, 12)}…${s.slice(-8)}`;
}

export function CampaignGraph({ nodes, edges }: Props) {
  const [selectedId, setSelectedId] = useState<string | null>(null);

  // Bố cục hai cột tất định: cột trái là các tên miền, cột phải là các đặc trưng hạ tầng dùng chung
  const layout = useMemo(() => {
    const domains = [...nodes.filter((n) => n.type === "domain")].sort((a, b) => a.id.localeCompare(b.id));
    const features = [...nodes.filter((n) => n.type !== "domain")].sort((a, b) => a.id.localeCompare(b.id));
    const rows = Math.max(domains.length, features.length, 1);
    const height = Math.max(260, rows * 68 + 60);
    const width = 760;

    const pos = new Map<string, { x: number; y: number }>();
    domains.forEach((n, idx) => {
      const step = (height - 70) / Math.max(domains.length, 1);
      pos.set(n.id, { x: 175, y: 45 + step * (idx + 0.5) });
    });
    features.forEach((n, idx) => {
      const step = (height - 70) / Math.max(features.length, 1);
      pos.set(n.id, { x: 565, y: 45 + step * (idx + 0.5) });
    });
    return { pos, width, height };
  }, [nodes]);

  if (nodes.length === 0) {
    return (
      <div className="empty-state">
        Chưa có cạnh liên kết hạ tầng nào cho chiến dịch này. Nhấn &ldquo;Chạy gom cụm Tầng 7&rdquo; để dựng đồ thị.
      </div>
    );
  }

  const selectedNode = nodes.find((n) => n.id === selectedId) || null;
  const connectedEdges = selectedId
    ? edges.filter((e) => e.src === selectedId || e.dst === selectedId)
    : [];

  return (
    <div>
      <div className="graph-canvas-wrap">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          width="100%"
          style={{ display: "block", maxHeight: 420 }}
          role="img"
          aria-label="Đồ thị liên kết hạ tầng giữa tên miền giả mạo và đặc trưng dùng chung"
        >
          {/* Nhãn 2 cột */}
          <text x="175" y="22" textAnchor="middle" fontSize="11" fontWeight="700" fill="var(--color-ink-muted)">
            TÊN MIỀN NGHI VẤN
          </text>
          <text x="565" y="22" textAnchor="middle" fontSize="11" fontWeight="700" fill="var(--color-ink-muted)">
            HẠ TẦNG / APK / CHỨNG CHỈ DÙNG CHUNG
          </text>

          {/* Các cạnh liên kết */}
          {edges.map((e) => {
            const p1 = layout.pos.get(e.src);
            const p2 = layout.pos.get(e.dst);
            if (!p1 || !p2) return null;
            const isHighlighted = !selectedId || e.src === selectedId || e.dst === selectedId;
            const midX = (p1.x + p2.x) / 2;
            const d = `M ${p1.x} ${p1.y} C ${midX} ${p1.y}, ${midX} ${p2.y}, ${p2.x} ${p2.y}`;
            return (
              <g key={e.id} opacity={isHighlighted ? 1 : 0.2}>
                <path
                  d={d}
                  fill="none"
                  stroke={EDGE_COLORS[e.strength] || "var(--graph-edge-weak)"}
                  strokeWidth={e.strength === "STRONG" ? 2.4 : e.strength === "MEDIUM" ? 1.8 : 1.3}
                  strokeDasharray={e.strength === "WEAK" ? "5 4" : undefined}
                />
                {selectedId && isHighlighted && (
                  <text
                    x={midX}
                    y={(p1.y + p2.y) / 2 - 5}
                    textAnchor="middle"
                    fontSize="10"
                    fontWeight="600"
                    fill="var(--color-ink-secondary)"
                  >
                    {e.type}
                  </text>
                )}
              </g>
            );
          })}

          {/* Các nút */}
          {nodes.map((n) => {
            const p = layout.pos.get(n.id);
            if (!p) return null;
            const fill = NODE_COLORS[n.type] || "var(--graph-other)";
            const active = selectedId === n.id;
            return (
              <g
                key={n.id}
                transform={`translate(${p.x}, ${p.y})`}
                style={{ cursor: "pointer" }}
                onClick={() => setSelectedId(active ? null : n.id)}
              >
                <rect
                  x={-130}
                  y={-18}
                  width={260}
                  height={36}
                  rx={8}
                  fill="var(--color-surface)"
                  stroke={active ? "var(--color-ink)" : fill}
                  strokeWidth={active ? 2.4 : 1.5}
                />
                <circle cx={-114} cy={0} r={5} fill={fill} />
                <text
                  x={-102}
                  y={-2}
                  fontSize="10"
                  fontWeight="700"
                  fill={fill}
                  style={{ textTransform: "uppercase" }}
                >
                  {n.type}
                </text>
                <text x={-102} y={11} fontSize="11" fontFamily="var(--font-mono)" fill="var(--color-ink)">
                  {shortLabel(n)}
                </text>
              </g>
            );
          })}
        </svg>

        <div className="graph-legend">
          <span><span className="legend-dot" style={{ background: "var(--graph-domain)" }} />Tên miền</span>
          <span><span className="legend-dot" style={{ background: "var(--graph-apk)" }} />APK</span>
          <span><span className="legend-dot" style={{ background: "var(--graph-ip)" }} />IP ngoài CDN</span>
          <span><span className="legend-dot" style={{ background: "var(--graph-c2)" }} />C2 Host</span>
          <span><span className="legend-dot" style={{ background: "var(--graph-cert)" }} />Chứng chỉ ký</span>
          <span style={{ marginLeft: "auto", color: "var(--color-ink-muted)" }}>
            Bấm vào một nút để soi cạnh liên kết
          </span>
        </div>
      </div>

      {selectedNode && (
        <div className="card" style={{ marginTop: "var(--space-3)" }}>
          <div className="card-head" style={{ marginBottom: "var(--space-2)" }}>
            <h2>Chi tiết nút: <span className="mono">{selectedNode.id}</span></h2>
            <button className="btn" onClick={() => setSelectedId(null)}>Bỏ chọn</button>
          </div>
          <ul className="evidence-list">
            {connectedEdges.map((e) => (
              <li key={e.id} className="evidence-item">
                <div className="form-row" style={{ justifyContent: "space-between" }}>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {e.src} → {e.dst}
                  </span>
                  <span className={`badge ${e.strength === "STRONG" ? "badge-critical" : e.strength === "MEDIUM" ? "badge-accent" : ""}`}>
                    {e.type} ({e.strength})
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
