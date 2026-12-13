import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard,
  ScanLine,
  Network,
  FileSearch,
  Package,
  Crosshair,
  Gauge,
  FileCheck2,
  ClipboardCheck,
  Activity,
  Bell,
  Keyboard,
  Moon,
  Sun,
  Search,
  Lock,
  LogOut,
  ExternalLink,
  RefreshCw,
  WifiOff,
  CheckCircle2,
  AlertCircle,
} from "lucide-react";
import {
  api,
  setAuthToken,
  type AuthState,
  type BenchRun,
  type NotificationItemRecord,
  type OverviewData,
  type PolicyRow,
  type RedTeamData,
  type ScanDetail,
  type ScanSummary,
} from "./api/client";
import { AuthModal } from "./components/AuthModal";
import { CommandPalette, type CommandItem } from "./components/CommandPalette";
import { NotificationsDrawer } from "./components/NotificationsDrawer";
import { ShortcutsModal } from "./components/ShortcutsModal";
import { ToastProvider, useToast } from "./components/ui";
import { BRAND } from "./config/brand";
import { BenchPage } from "./pages/BenchPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { LatticePage } from "./pages/LatticePage";
import { OverviewPage } from "./pages/OverviewPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { RedTeamPage } from "./pages/RedTeamPage";
import { SbomPage } from "./pages/SbomPage";
import { ScanDetailPage } from "./pages/ScanDetailPage";
import { ScanPage } from "./pages/ScanPage";
import { TriagePage } from "./pages/TriagePage";

type ScreenId =
  | "overview"
  | "scan"
  | "lattice"
  | "detail"
  | "triage"
  | "sbom"
  | "redteam"
  | "bench"
  | "policies"
  | "diagnostics";

const NAV_ITEMS: Array<{ id: ScreenId; label: string; icon: React.ReactNode }> = [
  { id: "overview", label: "Overview", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "scan", label: `${BRAND.modules.assay.name} · Scan`, icon: <ScanLine className="w-4 h-4" /> },
  { id: "lattice", label: `${BRAND.modules.lattice.name} · Graph`, icon: <Network className="w-4 h-4" /> },
  { id: "detail", label: "Scan Detail", icon: <FileSearch className="w-4 h-4" /> },
  { id: "triage", label: `${BRAND.modules.seal.name} & Triage`, icon: <ClipboardCheck className="w-4 h-4" /> },
  { id: "sbom", label: `${BRAND.modules.ledger.name} · SBOM`, icon: <Package className="w-4 h-4" /> },
  { id: "redteam", label: `${BRAND.modules.crucible.name} · Red Team`, icon: <Crosshair className="w-4 h-4" /> },
  { id: "policies", label: `${BRAND.modules.charter.name} · Policy`, icon: <FileCheck2 className="w-4 h-4" /> },
  { id: "bench", label: "Benchmarks", icon: <Gauge className="w-4 h-4" /> },
  { id: "diagnostics", label: "Diagnostics", icon: <Activity className="w-4 h-4" /> },
];

function KlyroConsoleShell() {
  const { pushToast } = useToast();
  const [screen, setScreen] = useState<ScreenId>("overview");
  const [darkMode, setDarkMode] = useState<boolean>(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [isOffline, setIsOffline] = useState<boolean>(
    typeof navigator !== "undefined" ? !navigator.onLine : false,
  );

  const [auth, setAuth] = useState<AuthState | null>(null);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [onboarding, setOnboarding] = useState<{
    completed_count: number;
    total_count: number;
    steps: Array<{ id: string; label: string; completed: boolean; detail?: string; action_screen: string }>;
  } | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [redteam, setRedteam] = useState<RedTeamData | null>(null);
  const [benchRuns, setBenchRuns] = useState<BenchRun[]>([]);
  const [policies, setPolicies] = useState<PolicyRow[]>([]);
  const [notifications, setNotifications] = useState<NotificationItemRecord[]>([]);

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [refreshingTools, setRefreshingTools] = useState(false);
  const [probingTool, setProbingTool] = useState<string | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  useEffect(() => {
    const handleOnline = () => setIsOffline(false);
    const handleOffline = () => setIsOffline(true);
    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
        setShortcutsOpen(false);
        setNotificationsOpen(false);
      } else if (!inInput && e.key === "?") {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      } else if (!inInput && !e.metaKey && !e.ctrlKey && e.key >= "1" && e.key <= "9") {
        const idx = Number(e.key) - 1;
        if (NAV_ITEMS[idx]) setScreen(NAV_ITEMS[idx].id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const refreshAll = useCallback(async () => {
    setLoadingOverview(true);
    setOverviewError(null);
    try {
      const [authRes, ovRes, scansRes, rtRes, benchRes, polRes, onbRes, ntfRes] = await Promise.all([
        api.authStatus(),
        api.overview(),
        api.scans(),
        api.redteam(),
        api.benchList(),
        api.policies(),
        api.onboarding(),
        api.notificationsList(),
      ]);
      setAuth(authRes);
      setOverview(ovRes);
      setScans(scansRes.scans);
      setRedteam(rtRes);
      setBenchRuns(benchRes.runs);
      setPolicies(polRes.policies);
      setOnboarding(onbRes);
      setNotifications(ntfRes.notifications);
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : `Unable to connect to ${BRAND.name} API`);
    } finally {
      setLoadingOverview(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleOpenScan = useCallback(async (scanId: string) => {
    setScreen("detail");
    setLoadingDetail(true);
    try {
      const d = await api.scanDetail(scanId);
      setActiveScan(d);
    } catch {
      setActiveScan(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const handleRefreshTools = useCallback(async () => {
    setRefreshingTools(true);
    try {
      await api.probeTool();
      await refreshAll();
      pushToast({
        tone: "info",
        title: "Scanner health probed",
        detail: "Updated live binary availability and probe latencies.",
      });
    } finally {
      setRefreshingTools(false);
    }
  }, [refreshAll, pushToast]);

  const handleProbeSingleTool = useCallback(
    async (toolName: string) => {
      setProbingTool(toolName);
      try {
        const res = await api.probeTool(toolName);
        setOverview((prev) => (prev ? { ...prev, tools: res.tools } : prev));
        const target = res.tools.find((t) => t.tool === toolName);
        pushToast({
          tone: target?.status === "available" ? "success" : "warning",
          title: `${toolName}: ${target?.status === "available" ? "Available" : "Unavailable"}`,
          detail: target?.version || target?.reason || undefined,
        });
      } finally {
        setProbingTool(null);
      }
    },
    [pushToast],
  );

  const handleMarkNotificationRead = useCallback(async (id: string) => {
    await api.notificationRead(id);
    setNotifications((prev) => prev.map((n) => (n.notification_id === id ? { ...n, read: true } : n)));
  }, []);

  const commandItems = useMemo<CommandItem[]>(() => {
    const navCmds: CommandItem[] = NAV_ITEMS.map((item) => ({
      id: `nav-${item.id}`,
      label: item.label,
      section: "Navigation",
      onSelect: () => setScreen(item.id),
    }));
    const scanCmds: CommandItem[] = scans.slice(0, 6).map((s) => ({
      id: `scan-${s.id}`,
      label: `Inspect ${s.file_name} (${s.verdict})`,
      section: "Recent Scans",
      onSelect: () => void handleOpenScan(s.id),
    }));
    return [...navCmds, ...scanCmds];
  }, [scans, handleOpenScan]);

  const isSignedIn = auth && auth.principal.role !== "viewer";
  const toolsTotal = overview?.tools.length || 0;
  const toolsReady = overview?.tools.filter((t) => t.status === "available").length || 0;
  const unreadCount = notifications.filter((n) => !n.read).length;

  return (
    <div className="min-h-screen flex flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Slim top maroon-to-gold hairline accent */}
      <div className="top-brand-accent w-full shrink-0 sticky top-0 z-40" aria-hidden="true" />

      <div className="flex-1 flex min-w-0">
        {/* Left Navigation Rail — 85-90% neutral warm surface */}
        <aside className="hidden md:flex w-64 shrink-0 flex-col border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] sticky top-[2px] h-[calc(100vh-2px)]">
          {/* Configurable Brand Slot (no trademarked logos) */}
          <div className="h-14 px-5 flex items-center gap-3 border-b border-[var(--border-hairline)]">
            {BRAND.logoUrl ? (
              <img
                src={BRAND.logoUrl}
                alt={`${BRAND.name} mark`}
                className="w-8 h-8 rounded-xl object-contain border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-1"
              />
            ) : (
              <div
                className="w-8 h-8 rounded-xl flex items-center justify-center font-bold text-sm tracking-tight text-[#FAF8F5] shrink-0"
                style={{
                  background: "linear-gradient(135deg, #6D0E16 0%, #3F0B0E 100%)",
                  boxShadow: "inset 0 0 0 1px rgba(240, 201, 124, 0.35)",
                }}
                aria-hidden="true"
              >
                {BRAND.monogram}
              </div>
            )}
            <div className="leading-tight min-w-0">
              <div className="text-[13px] font-bold tracking-tight text-[var(--text-primary)] truncate">
                {BRAND.name}
              </div>
              <div className="text-[11px] text-[var(--text-muted)] truncate">{BRAND.subtitle}</div>
            </div>
          </div>

          <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Primary navigation">
            {NAV_ITEMS.map((item) => {
              const active = screen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setScreen(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`relative w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] font-medium whitespace-nowrap cursor-pointer ${
                    active
                      ? "bg-[var(--bg-subtle)] text-[var(--maroon-700)] dark:text-[#F0C97C] font-semibold"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]/70 hover:text-[var(--text-primary)]"
                  }`}
                >
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute left-0 top-2 bottom-2 w-[3px] rounded-full bg-[var(--maroon-700)] dark:bg-[#D3A761]"
                    />
                  )}
                  <span
                    className={
                      active
                        ? "text-[var(--maroon-700)] dark:text-[#D3A761]"
                        : "text-[var(--text-muted)]"
                    }
                  >
                    {item.icon}
                  </span>
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="p-4 border-t border-[var(--border-hairline)] space-y-2 text-[11px] text-[var(--text-muted)]">
            <a
              href="/api/openapi.json"
              target="_blank"
              rel="noreferrer"
              className="flex items-center justify-between hover:text-[var(--text-primary)]"
            >
              <span>OpenAPI 3.1 Specification</span>
              <ExternalLink className="w-3 h-3" />
            </a>
            <div className="font-mono text-[10px] text-[var(--text-muted)]">
              Zero model execution · Signed evidence
            </div>
          </div>
        </aside>

        {/* Main Column */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Sticky Top Bar */}
          <header className="sticky top-[2px] z-30 h-14 px-4 sm:px-8 border-b border-[var(--border-hairline)] nav-glass flex items-center justify-between gap-4 shrink-0">
            <div className="flex items-center gap-3 min-w-0">
              <select
                value={screen}
                onChange={(e) => setScreen(e.target.value as ScreenId)}
                aria-label="Select console screen"
                className="md:hidden px-2.5 py-1.5 text-xs font-medium rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
              >
                {NAV_ITEMS.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="hidden sm:inline-flex items-center gap-2.5 px-3 py-1.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)] cursor-pointer"
              >
                <Search className="w-3.5 h-3.5" />
                <span>Search or jump…</span>
                <kbd className="ml-4 font-mono text-[10px] px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  ⌘K
                </kbd>
              </button>

              <div className="hidden lg:flex items-center gap-3 pl-3 text-[11px] text-[var(--text-muted)] border-l border-[var(--border-hairline)]">
                <span className="inline-flex items-center gap-1.5 font-medium text-[var(--text-secondary)]">
                  {overviewError || isOffline ? (
                    <AlertCircle className="w-3.5 h-3.5" style={{ color: "var(--sem-danger-text)" }} />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5" style={{ color: "var(--sem-success-text)" }} />
                  )}
                  {isOffline ? "Offline" : overviewError ? "API unreachable" : "Data source: live API"}
                </span>
                {toolsTotal > 0 && (
                  <button
                    type="button"
                    onClick={() => setScreen("diagnostics")}
                    className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)] hover:text-[var(--maroon-700)] dark:hover:text-[#F0C97C] cursor-pointer"
                  >
                    Scanners: {toolsReady}/{toolsTotal} ready
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleRefreshTools()}
                  disabled={refreshingTools}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw className={`w-3 h-3 ${refreshingTools ? "animate-spin" : ""}`} />
                  Probe
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setNotificationsOpen(true)}
                className="relative p-2 rounded-xl text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                aria-label="Open notifications"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span
                    className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full"
                    style={{ backgroundColor: "var(--sem-danger)" }}
                    aria-hidden="true"
                  />
                )}
              </button>
              <button
                type="button"
                onClick={() => setShortcutsOpen(true)}
                className="hidden sm:inline-flex p-2 rounded-xl text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                aria-label="Keyboard shortcuts (?)"
                title="Keyboard shortcuts (?)"
              >
                <Keyboard className="w-4 h-4" />
              </button>

              {isSignedIn ? (
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-mono text-[var(--text-secondary)]">
                    {auth.principal.username} · {auth.principal.role}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthToken(null);
                      void refreshAll();
                      pushToast({ tone: "info", title: "Signed out" });
                    }}
                    className="p-1.5 rounded-xl text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                    aria-label="Sign out"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setAuthModalOpen(true)}
                  className="btn-neutral px-3.5 py-1.5 text-xs inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 text-[var(--maroon-700)] dark:text-[#D3A761]" />
                  {auth?.admin_configured ? "Operator Sign In" : "Claim Admin"}
                </button>
              )}
              <button
                type="button"
                onClick={() => setDarkMode((d) => !d)}
                className="p-2 rounded-xl text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                aria-label="Toggle color appearance"
                title={darkMode ? "Switch to light mode" : "Switch to dark mode"}
              >
                {darkMode ? <Sun className="w-4 h-4 text-[#F0C97C]" /> : <Moon className="w-4 h-4" />}
              </button>
            </div>
          </header>

          <main className="flex-1 overflow-y-auto px-4 sm:px-8 py-8">
            <div className="max-w-6xl mx-auto">
              {isOffline && (
                <div
                  className="mb-6 surface-card p-4 flex items-center gap-3 text-xs"
                  style={{
                    borderColor: "var(--sem-warning)",
                    backgroundColor: "var(--sem-warning-bg)",
                    color: "var(--sem-warning-text)",
                  }}
                >
                  <WifiOff className="w-4 h-4 shrink-0" />
                  <span>
                    Browser appears offline. Live API operations will resume automatically once connectivity returns.
                  </span>
                </div>
              )}

              {overviewError && (
                <div
                  className="mb-6 surface-card p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                  style={{
                    borderColor: "var(--sem-danger)",
                    backgroundColor: "var(--sem-danger-bg)",
                  }}
                >
                  <div className="space-y-1">
                    <div
                      className="text-xs font-semibold uppercase tracking-wider flex items-center gap-1.5"
                      style={{ color: "var(--sem-danger-text)" }}
                    >
                      <AlertCircle className="w-4 h-4" />
                      Control Plane API Unreachable
                    </div>
                    <div className="text-xs text-[var(--text-secondary)] font-mono break-all">
                      {overviewError}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void refreshAll()}
                    className="btn-maroon px-4 py-2 text-xs whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Retry Connection
                  </button>
                </div>
              )}

              {screen === "overview" && (
                <OverviewPage
                  data={overview}
                  onboarding={onboarding}
                  loading={loadingOverview}
                  error={overviewError}
                  onRefreshTools={() => void handleRefreshTools()}
                  onProbeTool={(tool) => void handleProbeSingleTool(tool)}
                  probingTool={probingTool}
                  refreshingTools={refreshingTools}
                  onNavigate={(t) => setScreen(t as ScreenId)}
                  onOpenScan={(id) => void handleOpenScan(id)}
                />
              )}
              {screen === "scan" && (
                <ScanPage
                  onRequireAuth={() => setAuthModalOpen(true)}
                  onScanComplete={() => void refreshAll()}
                  onOpenScan={(id) => void handleOpenScan(id)}
                />
              )}
              {screen === "lattice" && (
                <LatticePage onNavigate={(t) => setScreen(t as ScreenId)} />
              )}
              {screen === "detail" && (
                <ScanDetailPage
                  scan={activeScan}
                  allScans={scans}
                  loading={loadingDetail}
                  onSelectScan={(id) => void handleOpenScan(id)}
                  onBack={() => setScreen("overview")}
                />
              )}
              {screen === "triage" && (
                <TriagePage scans={scans} onRequireAuth={() => setAuthModalOpen(true)} />
              )}
              {screen === "sbom" && <SbomPage scans={scans} />}
              {screen === "redteam" && (
                <RedTeamPage
                  data={redteam}
                  onReload={() => void refreshAll()}
                  onRequireAuth={() => setAuthModalOpen(true)}
                />
              )}
              {screen === "bench" && (
                <BenchPage
                  runs={benchRuns}
                  onReload={() => void refreshAll()}
                  onRequireAuth={() => setAuthModalOpen(true)}
                />
              )}
              {screen === "policies" && (
                <PoliciesPage
                  policies={policies}
                  scans={scans}
                  onReload={() => void refreshAll()}
                  onRequireAuth={() => setAuthModalOpen(true)}
                />
              )}
              {screen === "diagnostics" && (
                <DiagnosticsPage onRequireAuth={() => setAuthModalOpen(true)} />
              )}
            </div>
          </main>
        </div>

        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          items={commandItems}
          darkMode={darkMode}
          onToggleTheme={() => setDarkMode((d) => !d)}
        />
        <AuthModal
          open={authModalOpen}
          auth={auth}
          onClose={() => setAuthModalOpen(false)}
          onAuthenticated={() => {
            void refreshAll();
            pushToast({ tone: "success", title: "Authenticated" });
          }}
        />
        <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
        <NotificationsDrawer
          open={notificationsOpen}
          notifications={notifications}
          onClose={() => setNotificationsOpen(false)}
          onMarkRead={(id) => void handleMarkNotificationRead(id)}
        />
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <KlyroConsoleShell />
    </ToastProvider>
  );
}
