import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  LayoutDashboard,
  ScanLine,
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
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  X,
} from "lucide-react";
import {
  api,
  setAuthToken,
  type AuthState,
  type BenchRun,
  type RemoteBenchmarkSummary,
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

const BenchPage = React.lazy(() => import("./pages/BenchPage").then((m) => ({ default: m.BenchPage })));
const DiagnosticsPage = React.lazy(() => import("./pages/DiagnosticsPage").then((m) => ({ default: m.DiagnosticsPage })));
const EvidencePage = React.lazy(() => import("./pages/EvidencePage").then((m) => ({ default: m.EvidencePage })));
const OverviewPage = React.lazy(() => import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const PoliciesPage = React.lazy(() => import("./pages/PoliciesPage").then((m) => ({ default: m.PoliciesPage })));
const RedTeamPage = React.lazy(() => import("./pages/RedTeamPage").then((m) => ({ default: m.RedTeamPage })));
const SbomPage = React.lazy(() => import("./pages/SbomPage").then((m) => ({ default: m.SbomPage })));
const ScanDetailPage = React.lazy(() => import("./pages/ScanDetailPage").then((m) => ({ default: m.ScanDetailPage })));
const ScanPage = React.lazy(() => import("./pages/ScanPage").then((m) => ({ default: m.ScanPage })));
const TriagePage = React.lazy(() => import("./pages/TriagePage").then((m) => ({ default: m.TriagePage })));

type ScreenId =
  | "overview"
  | "scan"
  | "evidence"
  | "detail"
  | "triage"
  | "sbom"
  | "redteam"
  | "bench"
  | "policies"
  | "diagnostics";

const NAV_ITEMS: Array<{ id: ScreenId; label: string; shortLabel: string; icon: React.ReactNode }> = [
  { id: "overview", label: "Overview", shortLabel: "Home", icon: <LayoutDashboard className="w-4 h-4 shrink-0" /> },
  { id: "scan", label: "Scan a Model", shortLabel: "Scan", icon: <ScanLine className="w-4 h-4 shrink-0" /> },
  { id: "detail", label: "Scan Results", shortLabel: "Results", icon: <FileSearch className="w-4 h-4 shrink-0" /> },
  { id: "sbom", label: "AI SBOM", shortLabel: "AISBOM", icon: <Package className="w-4 h-4 shrink-0" /> },
  { id: "redteam", label: "AI Red Teaming", shortLabel: "Red Team", icon: <Crosshair className="w-4 h-4 shrink-0" /> },
  { id: "triage", label: "Findings & Triage", shortLabel: "Findings", icon: <ClipboardCheck className="w-4 h-4 shrink-0" /> },
  { id: "evidence", label: "Evidence & Coverage", shortLabel: "Evidence", icon: <FileSearch className="w-4 h-4 shrink-0" /> },
  { id: "policies", label: "Policies", shortLabel: "Policy", icon: <FileCheck2 className="w-4 h-4 shrink-0" /> },
  { id: "bench", label: "Benchmarks", shortLabel: "Bench", icon: <Gauge className="w-4 h-4 shrink-0" /> },
  { id: "diagnostics", label: "System Health", shortLabel: "Health", icon: <Activity className="w-4 h-4 shrink-0" /> },
];

const MOBILE_PRIMARY_SCREENS: ScreenId[] = ["overview", "scan", "sbom", "redteam"];

function readStoredBool(key: string, fallback: boolean): boolean {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === "true") return true;
    if (raw === "false") return false;
  } catch {
    // Ignore storage restriction in sandboxed environments
  }
  return fallback;
}

function KlyroConsoleShell() {
  const { pushToast } = useToast();
  const [screen, setScreen] = useState<ScreenId>("overview");
  const [darkMode, setDarkMode] = useState<boolean>(() => readStoredBool("platform_theme_dark", false));
  const [railPinned, setRailPinned] = useState<boolean>(() => readStoredBool("platform_navigation_expanded_v2", true));
  const [operationsOpen,setOperationsOpen]=useState(false);
  useEffect(()=>{if(['triage','evidence','policies','bench','diagnostics'].includes(screen))setOperationsOpen(true);},[screen]);
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState<boolean>(false);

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
  const [selectedBomId, setSelectedBomId] = useState<string | undefined>();
  const [selectedEvidenceScanId,setSelectedEvidenceScanId]=useState<string|undefined>();
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [redteam, setRedteam] = useState<RedTeamData | null>(null);
  const [benchRuns, setBenchRuns] = useState<BenchRun[]>([]);
  const [remoteBenchmarks, setRemoteBenchmarks] = useState<RemoteBenchmarkSummary | null>(null);
  const [policies, setPolicies] = useState<PolicyRow[]>([]);
  const [notifications, setNotifications] = useState<NotificationItemRecord[]>([]);

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [refreshingTools, setRefreshingTools] = useState(false);
  const [probingTool, setProbingTool] = useState<string | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const sessionEpoch=useRef(0);
  const detailGeneration=useRef(0);
  const clearPrivateWorkspace=useCallback(()=>{
    sessionEpoch.current++;detailGeneration.current++;
    setOverview(null);setScans([]);setActiveScan(null);setRedteam(null);setBenchRuns([]);setRemoteBenchmarks(null);setPolicies([]);setOnboarding(null);setNotifications([]);setSelectedBomId(undefined);setSelectedEvidenceScanId(undefined);setLoadingDetail(false);
    setOverviewError("Sign in to view model scans, findings, AI SBOMs and evidence. Private workspace data requires authentication.");
  },[]);

  const railExpanded = railPinned;

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
    try {
      window.localStorage.setItem("platform_theme_dark", String(darkMode));
    } catch {
      // Ignore storage restriction
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      window.localStorage.setItem("platform_navigation_expanded_v2", String(railPinned));
    } catch {
      // Ignore storage restriction
    }
  }, [railPinned]);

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
        setMobileDrawerOpen(false);
      } else if (!inInput && e.key === "?") {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      } else if (!inInput && !e.metaKey && !e.ctrlKey && e.key === "[") {
        setRailPinned((p) => !p);
      } else if (!inInput && !e.metaKey && !e.ctrlKey && e.key >= "1" && e.key <= "9") {
        const idx = Number(e.key) - 1;
        if (NAV_ITEMS[idx]) setScreen(NAV_ITEMS[idx].id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const refreshGeneration = useRef(0);
  const refreshAll = useCallback(async () => {
    const generation=++refreshGeneration.current;
    setLoadingOverview(true);
    setOverviewError(null);
    try {
      const authState=await api.authStatus();
      if(generation!==refreshGeneration.current)return;
      setAuth(authState);
      if(authState.principal.auth_method==='anonymous'){clearPrivateWorkspace();return;}
      // Publish each section when it arrives; slow diagnostics must not hold saved results.
      const failures:string[]=[];
      const load=async <T,>(name:string,promise:Promise<T>,apply:(value:T)=>void)=>{
        try{const value=await promise;if(generation===refreshGeneration.current)apply(value);}
        catch{failures.push(name);}
      };
      await Promise.all([
        load('Overview',api.overview(),setOverview).finally(()=>{if(generation===refreshGeneration.current)setLoadingOverview(false);}),
        load('Scans',api.scans(),value=>setScans(value.scans)),
        load('Red teaming',api.redteam(),setRedteam),
        load('Benchmarks',api.benchList(),value=>{setBenchRuns(value.runs);setRemoteBenchmarks(value.remote||null);}),
        load('Policies',api.policies(),value=>setPolicies(value.policies)),
        load('Onboarding',api.onboarding(),setOnboarding),
        load('Notifications',api.notificationsList(),value=>setNotifications(value.notifications)),
      ]);
      if(generation===refreshGeneration.current&&failures.length)setOverviewError(`Some workspace sections could not refresh: ${failures.join(', ')}. Successfully loaded sections remain available.`);
    } catch (err) {
      if(generation===refreshGeneration.current)setOverviewError(err instanceof Error ? err.message : `Unable to connect to ${BRAND.name} API`);
    } finally {
      if(generation===refreshGeneration.current)setLoadingOverview(false);
    }
  }, [clearPrivateWorkspace]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(()=>{
    if(!overview?.tool_health_state||overview.tool_health_state==='CURRENT')return;
    const epoch=sessionEpoch.current;
    const timer=window.setTimeout(()=>{void api.overview().then(value=>{if(epoch===sessionEpoch.current)setOverview(value);}).catch(()=>{});},2000);
    return ()=>window.clearTimeout(timer);
  },[overview]);

  const handleOpenScan = useCallback(async (scanId: string) => {
    const epoch=sessionEpoch.current,requestId=++detailGeneration.current;
    setScreen("detail");
    setLoadingDetail(true);
    try {
      const d = await api.scanDetail(scanId);
      if(epoch===sessionEpoch.current&&requestId===detailGeneration.current)setActiveScan(d);
    } catch {
      if(epoch===sessionEpoch.current&&requestId===detailGeneration.current)setActiveScan(null);
    } finally {
      if(epoch===sessionEpoch.current&&requestId===detailGeneration.current)setLoadingDetail(false);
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
      onSelect: () => { if(item.id==="detail"){detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);}setScreen(item.id); },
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
  const currentNav = NAV_ITEMS.find((i) => i.id === screen) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen flex flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Slim top maroon-to-gold hairline accent */}
      <div className="top-brand-accent w-full shrink-0 sticky top-0 z-40" aria-hidden="true" />

      <div className="flex-1 flex min-w-0">
        {/* Explicitly collapsible rail; pointer movement never relocates navigation targets */}
        <aside
          aria-label="Sidebar navigation"
          className={`hidden md:flex shrink-0 flex-col border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] sticky top-[2px] h-[calc(100vh-2px)] transition-[width] duration-200 ease-out z-30 ${
            railExpanded ? "w-[236px]" : "w-[60px]"
          }`}
        >
          {/* Brand Header & Pin Toggle */}
          <div className="h-14 px-3 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] overflow-hidden">
            <div className={`${railExpanded ? "flex" : "hidden"} items-center gap-2.5 min-w-0`}>
              {BRAND.logoUrl ? (
                <img
                  src={BRAND.logoUrl}
                  alt={`${BRAND.name} mark`}
                  className="w-8 h-8 rounded-xl object-contain border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-1 shrink-0"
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
              {railExpanded && (
                <div className="leading-tight min-w-0">
                  <div className="text-[13px] font-bold tracking-tight text-[var(--text-primary)] truncate">
                    {BRAND.name}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate">{BRAND.subtitle}</div>
                </div>
              )}
            </div>
            { (
              <button
                type="button"
                onClick={() => setRailPinned((p) => !p)}
                aria-label={railPinned ? "Collapse navigation rail" : "Pin navigation rail open"}
                aria-pressed={railPinned}
                title={railPinned ? "Unpin rail ([)" : "Pin rail open ([)"}
                className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] shrink-0 cursor-pointer"
              >
                {railPinned ? <PanelLeftClose className="w-3.5 h-3.5" /> : <PanelLeftOpen className="w-3.5 h-3.5" />}
              </button>
            )}
          </div>

          <nav
            className="flex-1 p-2 space-y-1 overflow-y-auto panel-scroll"
            aria-label="Primary navigation"
          >
            {[false,true].map(advanced=><React.Fragment key={String(advanced)}>{advanced&&<div className="px-2 py-3"><button type="button" aria-label="Review & administration" aria-expanded={operationsOpen} onClick={()=>setOperationsOpen(value=>!value)} className="text-[11px] text-[var(--text-muted)] font-semibold w-full text-left">{railExpanded?<><span aria-hidden="true">{operationsOpen?"− ":"+ "}</span>Review &amp; administration</>:<span aria-hidden="true">•••</span>}</button></div>}<div hidden={advanced&&!operationsOpen}>{NAV_ITEMS.filter(item=>['triage','evidence','policies','bench','diagnostics'].includes(item.id)===advanced).map((item, index) => {
              const active = screen === item.id;
              return (
                <React.Fragment key={item.id}>
                  <button
                    type="button"
                    onClick={() => { if(item.id==="detail"){detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);}setScreen(item.id); }}
                    aria-current={active ? "page" : undefined}
                    aria-label={item.label}
                    title={!railExpanded ? item.label : undefined}
                    className={`relative w-full flex items-center ${
                      railExpanded ? "gap-2.5 px-2.5 justify-start" : "justify-center px-0"
                    } py-2 rounded-xl text-[13px] font-medium whitespace-nowrap cursor-pointer ${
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
                    {railExpanded && <span className="truncate">{item.label}</span>}
                  </button>
                </React.Fragment>
              );
            })}</div></React.Fragment>)}
          </nav>

          <div className="p-2.5 border-t border-[var(--border-hairline)] text-[11px] text-[var(--text-muted)]">
            {railExpanded ? (
              <div className="space-y-1.5 px-1">
                <a
                  href="/api/openapi.json"
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between hover:text-[var(--text-primary)]"
                >
                  <span>OpenAPI 3.1 Spec</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
                <div className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                  Zero execution · Signed evidence
                </div>
              </div>
            ) : (
              <a
                href="/api/openapi.json"
                target="_blank"
                rel="noreferrer"
                title="OpenAPI 3.1 Specification"
                aria-label="OpenAPI 3.1 Specification"
                className="flex items-center justify-center p-1.5 rounded-lg hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              >
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            )}
          </div>
        </aside>

        {/* Main Column */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Sticky Top Bar */}
          <header className="sticky top-[2px] z-20 h-14 px-4 sm:px-8 border-b border-[var(--border-hairline)] nav-glass flex items-center justify-between gap-4 shrink-0">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileDrawerOpen(true)}
                aria-label="Open navigation menu"
                className="md:hidden p-2 rounded-xl text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
              >
                <Menu className="w-4 h-4" />
              </button>
              <span className="md:hidden text-xs font-semibold text-[var(--text-primary)] truncate">
                {currentNav.label}
              </span>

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
                  {isOffline ? "Offline" : overviewError ? "API unreachable" : "Live API"}
                </span>
                {toolsTotal > 0 && (
                  <button
                    type="button"
                    onClick={() => setScreen("diagnostics")}
                    className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)] hover:text-[var(--maroon-700)] dark:hover:text-[#F0C97C] cursor-pointer"
                  >
                    Scanners: {toolsReady}/{toolsTotal}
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

            <div className="flex items-center gap-1.5 sm:gap-2">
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
                  <span className="hidden sm:inline font-mono text-[var(--text-secondary)]">
                    {auth.principal.username} · {auth.principal.role}
                  </span>
                  {auth.principal.auth_method === "local_admin" ? <span className="text-[var(--text-muted)]" title="Local testing access. Set KLYRO_LOCAL_ADMIN=0 and restart to disable.">Local testing</span> : <button
                    type="button"
                    onClick={() => {
                      setAuthToken(null);
                      refreshGeneration.current++;clearPrivateWorkspace();setAuth(null);setScreen('overview');
                      void refreshAll();
                      pushToast({ tone: "info", title: "Signed out" });
                    }}
                    className="p-1.5 rounded-xl text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                    aria-label="Sign out"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                  </button>}
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setAuthModalOpen(true)}
                  className="btn-neutral px-3 py-1.5 text-xs inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 text-[var(--maroon-700)] dark:text-[#D3A761]" />
                  {auth?.admin_configured ? "Sign In" : "Claim Admin"}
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

          <main className="flex-1 overflow-y-auto px-4 sm:px-8 py-6 sm:py-8 pb-24 md:pb-8">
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
                      {auth?.principal.auth_method==='anonymous'?'Workspace sign-in required':'Workspace update needs attention'}
                    </div>
                    <div className="text-xs text-[var(--text-secondary)] font-mono break-all">
                      {overviewError}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {if(auth?.principal.auth_method==='anonymous')setAuthModalOpen(true);else void refreshAll();}}
                    className="btn-maroon px-4 py-2 text-xs whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {auth?.principal.auth_method==='anonymous'?'Open sign-in':'Retry workspace refresh'}
                  </button>
                </div>
              )}

              <React.Suspense key={JSON.stringify(auth?.principal||null)} fallback={<div className="surface-card p-8 text-center text-sm text-[var(--text-secondary)]">Loading workspace section…</div>}>
              {screen === "overview" && (
                <OverviewPage
                  data={overview}
                  assessmentScans={scans}
                  onboarding={onboarding}
                  loading={loadingOverview}
                  error={overviewError}
                  onRefreshTools={() => void handleRefreshTools()}
                  onProbeTool={(tool) => void handleProbeSingleTool(tool)}
                  probingTool={probingTool}
                  refreshingTools={refreshingTools}
                  onNavigate={(t) => {if(t==='detail'){detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);}setScreen(t as ScreenId);}}
                  onOpenScan={(id) => void handleOpenScan(id)}
                />
              )}
              {screen === "scan" && (
                <ScanPage
                  onRequireAuth={() => setAuthModalOpen(true)}
                  onScanComplete={() => void refreshAll()}
                  onOpenScan={(id) => void handleOpenScan(id)}
                  onNavigate={(target, scanId) => { if (target === "sbom") setSelectedBomId(scanId); if(target==="redteam")setSelectedEvidenceScanId(scanId); setScreen(target as ScreenId); }}
                />
              )}
              {screen === "evidence" && (
                <EvidencePage scans={scans} onOpenScan={id=>void handleOpenScan(id)} onNavigate={(t) => {if(t==='detail'){detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);}setScreen(t as ScreenId);}} />
              )}
              {screen === "detail" && (
                <ScanDetailPage
                  scan={activeScan}
                  allScans={scans}
                  loading={loadingDetail}
                  onSelectScan={(id) => void handleOpenScan(id)}
                  onBack={() => {detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);setScreen('detail');}}
                  onStartScan={()=>setScreen('scan')}
                  onNavigate={(target,scanId)=>{if(target==='sbom')setSelectedBomId(scanId);else setSelectedEvidenceScanId(scanId);setScreen(target);}}
                />
              )}
              {screen === "triage" && (
                <TriagePage scans={scans} onRequireAuth={() => setAuthModalOpen(true)} />
              )}
              {screen === "sbom" && <SbomPage scans={scans} initialScanId={selectedBomId} onCreated={()=>void refreshAll()} />}
              {screen === "redteam" && (
                <RedTeamPage
                  initialScanId={selectedEvidenceScanId}
                  data={redteam}
                  onReload={() => void refreshAll()}
                  onRequireAuth={() => setAuthModalOpen(true)}
                />
              )}
              {screen === "bench" && (
                <BenchPage
                  runs={benchRuns}
                  remote={remoteBenchmarks}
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
              </React.Suspense>
            </div>
          </main>
        </div>

        {/* Mobile Bottom Navigation Bar */}
        <nav
          aria-label="Mobile quick navigation"
          className="md:hidden fixed bottom-0 inset-x-0 z-30 h-16 px-2 border-t border-[var(--border-hairline)] nav-glass flex items-center justify-around"
        >
          {MOBILE_PRIMARY_SCREENS.map((id) => {
            const item = NAV_ITEMS.find((n) => n.id === id)!;
            const active = screen === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setScreen(id)}
                aria-current={active ? "page" : undefined}
                className={`flex flex-col items-center justify-center gap-1 px-3 py-1.5 rounded-xl text-[11px] font-medium cursor-pointer ${
                  active
                    ? "text-[var(--maroon-700)] dark:text-[#F0C97C] font-semibold"
                    : "text-[var(--text-muted)]"
                }`}
              >
                {item.icon}
                <span>{item.shortLabel}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => setMobileDrawerOpen(true)}
            className="flex flex-col items-center justify-center gap-1 px-3 py-1.5 rounded-xl text-[11px] font-medium text-[var(--text-muted)] cursor-pointer"
          >
            <Menu className="w-4 h-4" />
            <span>More</span>
          </button>
        </nav>

        {/* Mobile Slide-Over Navigation Drawer */}
        {mobileDrawerOpen && (
          <div className="md:hidden fixed inset-0 z-50 flex">
            <div
              className="fixed inset-0 bg-black/40 backdrop-blur-[2px]"
              onClick={() => setMobileDrawerOpen(false)}
              aria-hidden="true"
            />
            <div
              role="dialog"
              aria-modal="true"
              aria-label="Navigation menu"
              className="relative w-72 max-w-[85vw] h-full bg-[var(--bg-surface)] border-r border-[var(--border-hairline)] flex flex-col shadow-[var(--shadow-elevated)] animate-fade-in"
            >
              <div className="h-14 px-4 flex items-center justify-between border-b border-[var(--border-hairline)]">
                <span className="text-sm font-bold text-[var(--text-primary)]">{BRAND.name}</span>
                <button
                  type="button"
                  onClick={() => setMobileDrawerOpen(false)}
                  aria-label="Close navigation menu"
                  className="p-1.5 rounded-lg text-[var(--text-muted)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <nav className="flex-1 p-3 space-y-1 overflow-y-auto panel-scroll" aria-label="All sections">
                {NAV_ITEMS.map((item) => {
                  const active = screen === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        if(item.id==="detail"){detailGeneration.current++;setLoadingDetail(false);setActiveScan(null);}
                        setScreen(item.id);
                        setMobileDrawerOpen(false);
                      }}
                      aria-current={active ? "page" : undefined}
                      className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-medium cursor-pointer ${
                        active
                          ? "bg-[var(--bg-subtle)] text-[var(--maroon-700)] dark:text-[#F0C97C] font-semibold"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                      }`}
                    >
                      {item.icon}
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>
          </div>
        )}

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
