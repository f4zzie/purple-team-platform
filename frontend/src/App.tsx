import { Component, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { NavLink, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { ApiError, get, post, setCsrf, setSignedOutHandler } from "./api";
import { type App, AppContext, asApiError, useAction, useApi, useApp, useRole } from "./hooks";
import { Account } from "./pages/Account";
import { Audit } from "./pages/Audit";
import { CampaignPage, Campaigns, Compare } from "./pages/Campaigns";
import { Coverage } from "./pages/Coverage";
import { Detections } from "./pages/Detections";
import { Lab } from "./pages/Lab";
import { Overview } from "./pages/Overview";
import { Reports } from "./pages/Reports";
import { RulePage } from "./pages/Rule";
import { Rules } from "./pages/Rules";
import { RunPage } from "./pages/Run";
import { Runs } from "./pages/Runs";
import { SimulationPage } from "./pages/Simulation";
import { Simulations } from "./pages/Simulations";
import { Suggestions } from "./pages/Suggestions";
import { Telemetry } from "./pages/Telemetry";
import { Users } from "./pages/Users";
import type { Me, Meta, Origin, User } from "./types";
import { Button, Empty, ErrorBox, Input, PageHead } from "./ui";

export function Root() {
  const [user, setUser] = useState<User | null>();
  const [error, setError] = useState<ApiError>();
  const enter = useCallback((me: Me) => {
    setCsrf(me.csrf_token);
    setUser(me.user);
  }, []);
  const load = useCallback(() => {
    setError(undefined);
    get<Me>("/auth/me").then(enter, (caught: unknown) => {
      const problem = asApiError(caught);
      if (problem.status === 401) setUser(null);
      else setError(problem);
    });
  }, [enter]);
  useEffect(() => {
    setSignedOutHandler(() => setUser(null));
    load();
  }, [load]);
  if (error) return <main className="alone"><ErrorBox error={error} retry={load} /></main>;
  if (user === undefined) return <main className="alone"><p role="status">Loading</p></main>;
  if (user === null) return <Login onLogin={enter} />;
  return <Shell key={user.id} user={user} onLogout={() => setUser(null)} />;
}

function Logo() {
  return (
    <svg viewBox="0 0 32 32" width="28" height="28" aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="#4b34b0" />
      <path d="M5 16h5m12 0h5" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" />
      <circle cx="12.5" cy="16" r="3.2" fill="none" stroke="#fff" strokeWidth="2.4" />
      <circle cx="20" cy="16" r="3.2" fill="#fff" />
    </svg>
  );
}

function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = useAction(async () => onLogin(await post<Me>("/auth/login", { username, password })));
  useEffect(() => { document.title = "Sign in | Purple Team Validation"; }, []);
  return (
    <main className="alone">
      <form className="login" onSubmit={(e) => { e.preventDefault(); void login.run(); }}>
        <Logo />
        <h1>Purple Team Detection Validation</h1>
        <p className="lead">When it happened in the lab, did we detect it? If not, which link broke?</p>
        <ErrorBox error={login.error} />
        <Input label="User name" value={username} onChange={setUsername} autoComplete="username" required autoFocus />
        <Input label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" required />
        <Button look="primary" type="submit" busy={login.busy}>Sign in</Button>
        <small>There is no default account. Create the first one with <code>ptp create-admin</code>.</small>
      </form>
    </main>
  );
}

const NAV: { title: string; items: { to: string; label: string; admin?: boolean }[] }[] = [
  { title: "Validate", items: [
    { to: "/", label: "Overview" },
    { to: "/simulations", label: "Simulations" },
    { to: "/campaigns", label: "Campaigns" },
    { to: "/runs", label: "Runs" },
  ] },
  { title: "Understand", items: [
    { to: "/detections", label: "Verdicts" },
    { to: "/coverage", label: "ATT&CK coverage" },
    { to: "/telemetry", label: "Telemetry" },
  ] },
  { title: "Improve", items: [
    { to: "/suggestions", label: "Suggestions" },
    { to: "/rules", label: "Rules" },
    { to: "/reports", label: "Reports" },
  ] },
  { title: "Administer", items: [
    { to: "/lab", label: "Lab and agents" },
    { to: "/users", label: "Users", admin: true },
    { to: "/audit", label: "Audit log", admin: true },
  ] },
];

function readStored(key: string, allowed: string[], fallback: string): string {
  const value = localStorage.getItem(key);
  return value && allowed.includes(value) ? value : fallback;
}

function Shell({ user, onLogout }: { user: User; onLogout: () => void }) {
  const meta = useApi<Meta>("/meta");
  const [origin, setOriginState] = useState<Origin>(() => readStored("ptp.origin", ["synthetic", "lab"], "synthetic") as Origin);
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const setOrigin = useCallback((value: Origin) => {
    localStorage.setItem("ptp.origin", value);
    setOriginState(value);
  }, []);
  const notify = useCallback((text: string) => setNotice(text), []);
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(""), 6000);
    return () => clearTimeout(timer);
  }, [notice]);
  useEffect(() => {
    setOpen(false);
    window.scrollTo(0, 0);
  }, [pathname]);
  const logout = useAction(async () => {
    await post("/auth/logout");
    navigate("/");
    onLogout();
  });
  const app = useMemo<App>(() => ({ user, meta: meta.data, origin, setOrigin, notify }), [user, meta.data, origin, setOrigin, notify]);
  return (
    <AppContext.Provider value={app}>
      <a className="skip" href="#content">Skip to content</a>
      <div className={open ? "shell open" : "shell"}>
        <aside>
          <div className="brand"><Logo /><span>Purple Team<br />Validation</span></div>
          <button type="button" className="btn menu" aria-expanded={open} onClick={() => setOpen(!open)}>Menu</button>
          <nav aria-label="Main">
            {NAV.map((group) => {
              const items = group.items.filter((i) => !i.admin || user.role === "admin");
              return (
                <div key={group.title}>
                  <h2>{group.title}</h2>
                  {items.map((i) => <NavLink key={i.to} to={i.to} end={i.to === "/"}>{i.label}</NavLink>)}
                </div>
              );
            })}
          </nav>
          <div className="whoami">
            <NavLink to="/account">{user.username}</NavLink>
            <small>{user.role}{user.role === "viewer" && ", read only"}</small>
            <Button look="quiet" busy={logout.busy} onClick={() => void logout.run()}>Sign out</Button>
            <Theme />
            {meta.data && <small>Version {meta.data.version}, ATT&amp;CK {meta.data.attack_version}</small>}
          </div>
        </aside>
        <main id="content" tabIndex={-1}>
          <ErrorBox error={logout.error} />
          <Boundary key={pathname}>
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/simulations" element={<Simulations />} />
              <Route path="/simulations/:id" element={<SimulationPage />} />
              <Route path="/campaigns" element={<Campaigns />} />
              <Route path="/campaigns/compare" element={<Compare />} />
              <Route path="/campaigns/:id" element={<CampaignPage />} />
              <Route path="/runs" element={<Runs />} />
              <Route path="/runs/:id" element={<RunPage />} />
              <Route path="/detections" element={<Detections />} />
              <Route path="/coverage" element={<Coverage />} />
              <Route path="/telemetry" element={<Telemetry />} />
              <Route path="/suggestions" element={<Suggestions />} />
              <Route path="/rules" element={<Rules />} />
              <Route path="/rules/:id" element={<RulePage />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/lab" element={<Lab />} />
              <Route path="/users" element={<Guard><Users /></Guard>} />
              <Route path="/audit" element={<Guard><Audit /></Guard>} />
              <Route path="/account" element={<Account />} />
              <Route path="*" element={<Empty title="There is no such page">Choose a page from the menu.</Empty>} />
            </Routes>
          </Boundary>
        </main>
      </div>
      <div className="toast" role="status" aria-live="polite">{notice && <span>{notice}</span>}</div>
    </AppContext.Provider>
  );
}

function Guard({ children }: { children: ReactNode }) {
  return useRole("admin") ? children : <Empty title="This page is for administrators">Your role is {useApp().user.role}.</Empty>;
}

function Theme() {
  const [theme, setTheme] = useState(() => readStored("ptp.theme", ["light", "dark"], "auto"));
  useEffect(() => {
    if (theme === "auto") {
      delete document.documentElement.dataset.theme;
      localStorage.removeItem("ptp.theme");
    } else {
      document.documentElement.dataset.theme = theme;
      localStorage.setItem("ptp.theme", theme);
    }
  }, [theme]);
  return (
    <label className="theme">
      Theme
      <select value={theme} onChange={(e) => setTheme(e.target.value)}>
        <option value="auto">System</option>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
      </select>
    </label>
  );
}

/** A bug in one page must not take the menu with it. */
class Boundary extends Component<{ children: ReactNode }, { failed: string }> {
  state = { failed: "" };
  static getDerivedStateFromError(error: unknown) {
    return { failed: error instanceof Error ? error.message : String(error) };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <>
        <PageHead title="This page failed" />
        <ErrorBox error={new ApiError(this.state.failed, 0, "client", "")} retry={() => this.setState({ failed: "" })} />
      </>
    );
  }
}
