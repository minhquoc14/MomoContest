import React from "react";

export function SeverityBadge({ level }: { level: string | null | undefined }) {
  const v = (level || "UNKNOWN").toUpperCase();
  const cls =
    v === "CRITICAL" ? "badge-critical" :
    v === "HIGH" ? "badge-high" :
    v === "MEDIUM" ? "badge-medium" :
    v === "LOW" ? "badge-low" : "";
  return <span className={`badge ${cls}`}>{v}</span>;
}

export function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  const v = (verdict || "CHƯA ĐÁNH GIÁ").toUpperCase();
  const cls =
    v === "CONFIRMED_PHISHING" ? "badge-critical" :
    v === "SUSPICIOUS" ? "badge-high" :
    v === "CLEAN" ? "badge-low" : "";
  const label =
    v === "CONFIRMED_PHISHING" ? "Xác nhận giả mạo" :
    v === "SUSPICIOUS" ? "Đáng ngờ" :
    v === "CLEAN" ? "Sạch" :
    v === "UNKNOWN" ? "Chưa đủ dữ liệu" : v;
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function VerifyBadge({ status }: { status: string }) {
  const s = status.toUpperCase();
  const cls = s === "VERIFIED" ? "badge-critical" : s === "PARTIAL" ? "badge-medium" : "";
  const label = s === "VERIFIED" ? "Đã xác minh (Luật)" : s === "PARTIAL" ? "Bằng chứng một phần" : "Bị loại";
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function OriginBadge({ origin }: { origin: string }) {
  const cls = origin === "LIVE" ? "badge-accent" : origin === "DEMO" ? "badge-info" : "";
  return <span className={`badge ${cls}`}>{origin}</span>;
}

export function CaseStatusBadge({ status }: { status: string }) {
  const s = status.toUpperCase();
  const cls =
    s === "APPROVED" ? "badge-low" :
    s === "REJECTED" ? "badge-critical" :
    s === "SUBMITTED" ? "badge-accent" :
    s === "RESOLVED" ? "badge-info" : "badge-medium";
  const label =
    s === "PENDING" ? "Chờ người duyệt" :
    s === "APPROVED" ? "Đã duyệt" :
    s === "REJECTED" ? "Từ chối" :
    s === "SUBMITTED" ? "Đã gửi gỡ bỏ" :
    s === "RESOLVED" ? "Đã gỡ xong" : s;
  return <span className={`badge ${cls}`}>{label}</span>;
}
