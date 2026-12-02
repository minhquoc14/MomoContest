import React, { useEffect, useState } from "react";
import { Activity, FileSearch, Globe, LogOut, Network, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, getToken, setToken, type DataOrigin, type UserInfo } from "./api";
import { ApksPage } from "./pages/ApksPage";
import { CampaignsPage } from "./pages/CampaignsPage";
import { CasesPage } from "./pages/CasesPage";
import { DomainsPage } from "./pages/DomainsPage";
import { OverviewPage } from "./pages/OverviewPage";

type TabKey = "overview" | "domains" | "apks" | "campaigns" | "cases";

const TABS: Array<{ key: TabKey; label: string; subtitle: string; icon: React.ReactNode }> = [
  { key: "overview", label: "Tổng quan", subtitle: "Tình trạng hệ thống và chấm điểm tên miền tức thì", icon: <Activity size={16} /> },
  { key: "domains", label: "Tên miền", subtitle: "Ứng viên Tầng 1–4, bằng chứng đối chiếu bằng code", icon: <Globe size={16} /> },
  { key: "apks", label: "Phân tích APK", subtitle: "Cách ly, phân tích tĩnh Tầng 5 và xác minh 10 luật Tầng 6", icon: <FileSearch size={16} /> },
  { key: "campaigns", label: "Chiến dịch & Đồ thị", subtitle: "Liên kết hạ tầng chung và gợi ý pivot Tầng 7", icon: <Network size={16} /> },
  { key: "cases", label: "Duyệt vụ việc", subtitle: "Phê duyệt bởi con người và sinh dự thảo gỡ bỏ Tầng 8", icon: <ShieldCheck size={16} /> },
];

export function App() {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [booting, setBooting] = useState(true);
  const [tab, setTab] = useState<TabKey>("overview");
  const [originFilter, setOriginFilter] = useState<"" | DataOrigin>("");

  const [username, setUsername] = useState("giamkhao");
  const [password, setPassword] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);

  useEffect(() => {
    if (!getToken()) {
      setBooting(false);
      return;
    }
    api.me()
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setBooting(false));
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoggingIn(true);
    setLoginErr(null);
    try {
      const res = await api.login(username, password);
      setToken(res.access_token);
      setUser(res.user);
      setPassword("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : "Đăng nhập thất bại. Kiểm tra lại tài khoản.");
    } finally {
      setLoggingIn(false);
    }
  }

  function handleLogout() {
    setToken(null);
    setUser(null);
  }

  if (booting) {
    return (
      <div className="login-shell">
        <div className="card">Đang kiểm tra phiên đăng nhập...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="login-shell">
        <form className="login-card" onSubmit={handleLogin}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="brand-icon">
              <ShieldAlert size={18} />
            </div>
            <div>
              <h1 style={{ fontSize: 18 }}>Săn tận nguồn</h1>
              <div style={{ fontSize: 12, color: "var(--color-ink-muted)" }}>
                Nền tảng Tình báo Chống Lừa đảo &amp; Mã độc APK
              </div>
            </div>
          </div>

          <p style={{ margin: 0, fontSize: 13, color: "var(--color-ink-secondary)" }}>
            Đăng nhập bằng tài khoản phân tích hoặc tài khoản giám khảo để truy cập kho bằng chứng, chấm điểm tên miền và phân tích APK.
          </p>

          {loginErr && <div className="alert alert-error">{loginErr}</div>}

          <div className="field">
            <label htmlFor="login-username">Tên đăng nhập</label>
            <input
              id="login-username"
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
            />
          </div>

          <div className="field">
            <label htmlFor="login-password">Mật khẩu</label>
            <input
              id="login-password"
              type="password"
              className="input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>

          <button className="btn btn-primary" type="submit" disabled={loggingIn}>
            {loggingIn ? "Đang đăng nhập..." : "Đăng nhập vào hệ thống"}
          </button>
        </form>
      </div>
    );
  }

  const activeMeta = TABS.find((t) => t.key === tab) || TABS[0];
  const origin = originFilter || undefined;
  const canWrite = user.role === "admin" || user.role === "analyst";

  return (
    <div className="app-shell">
      <aside className="side-rail">
        <div className="brand-mark">
          <div className="brand-icon">
            <ShieldAlert size={18} />
          </div>
          <div>
            <div className="brand-title">Săn tận nguồn</div>
            <div className="brand-sub">Anti-Scam Workbench</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Điều hướng chính">
          {TABS.map((t) => (
            <button
              key={t.key}
              className={`nav-item ${tab === t.key ? "active" : ""}`}
              onClick={() => setTab(t.key)}
            >
              {t.icon}
              <span>{t.label}</span>
            </button>
          ))}
        </nav>

        <div className="rail-footer">
          <div className="user-chip">
            <div>
              <strong>{user.full_name || user.username}</strong>
              <span className="mono">{user.username} · {user.role}</span>
            </div>
          </div>
          <button className="btn btn-ghost-dark" onClick={handleLogout}>
            <LogOut size={14} />
            <span>Đăng xuất</span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{activeMeta.label}</h1>
            <p>{activeMeta.subtitle}</p>
          </div>
          <div className="topbar-controls">
            <label htmlFor="origin-filter" style={{ fontSize: 12, fontWeight: 600, color: "var(--color-ink-muted)" }}>
              Nguồn dữ liệu
            </label>
            <select
              id="origin-filter"
              className="select input-inline"
              value={originFilter}
              onChange={(e) => setOriginFilter(e.target.value as "" | DataOrigin)}
            >
              <option value="">Tất cả (LIVE + DEMO)</option>
              <option value="LIVE">Chỉ LIVE (dữ liệu thật)</option>
              <option value="DEMO">Chỉ DEMO (mẫu minh hoạ)</option>
            </select>
          </div>
        </header>

        <main className="page-body">
          {tab === "overview" && <OverviewPage origin={origin} onNavigate={setTab} />}
          {tab === "domains" && <DomainsPage origin={origin} canWrite={canWrite} />}
          {tab === "apks" && <ApksPage origin={origin} canWrite={canWrite} />}
          {tab === "campaigns" && <CampaignsPage origin={origin} canWrite={canWrite} />}
          {tab === "cases" && <CasesPage origin={origin} canWrite={canWrite} />}
        </main>
      </div>
    </div>
  );
}
