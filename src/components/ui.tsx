import React, { createContext, useCallback, useContext, useEffect, useId, useRef, useState } from "react";
import { AlertCircle, CheckCircle2, Info, X, AlertTriangle } from "lucide-react";

/* ============================================================================
 * 1. AnimatedNumber — smooth 220ms numeral transition respecting reduced motion
 * ========================================================================== */
export function AnimatedNumber({
  value,
  decimals = 0,
  suffix = "",
  className = "",
}: {
  value: number;
  decimals?: number;
  suffix?: string;
  className?: string;
}) {
  const [display, setDisplay] = useState<number>(value);
  const prevRef = useRef<number>(value);

  useEffect(() => {
    const startVal = prevRef.current;
    const endVal = value;
    prevRef.current = endVal;
    if (startVal === endVal) {
      setDisplay(endVal);
      return;
    }
    const reduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      setDisplay(endVal);
      return;
    }

    const duration = 240;
    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(startVal + (endVal - startVal) * eased);
      if (progress < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        setDisplay(endVal);
      }
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [value]);

  const formatted =
    decimals > 0 ? display.toFixed(decimals) : Math.round(display).toLocaleString();

  return (
    <span className={`tabular-nums ${className}`}>
      {formatted}
      {suffix}
    </span>
  );
}

/* ============================================================================
 * 2. SegmentedControl — keyboard-operable radio group with maroon/neutral surface
 * ========================================================================== */
export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  size = "sm",
}: {
  options: SegmentedOption<T>[];
  value: T;
  onChange: (val: T) => void;
  ariaLabel: string;
  size?: "sm" | "md";
}) {
  const idx = options.findIndex((o) => o.value === value);

  const handleKeyDown = (e: React.KeyboardEvent, i: number) => {
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      e.preventDefault();
      const next = options[(i + 1) % options.length];
      onChange(next.value);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      e.preventDefault();
      const prev = options[(i - 1 + options.length) % options.length];
      onChange(prev.value);
    }
  };

  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className="inline-flex items-center p-1 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] gap-0.5"
    >
      {options.map((opt, i) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            tabIndex={active || (idx === -1 && i === 0) ? 0 : -1}
            onClick={() => onChange(opt.value)}
            onKeyDown={(e) => handleKeyDown(e, i)}
            className={`${size === "sm" ? "px-3 py-1.5 text-xs" : "px-3.5 py-2 text-xs"} rounded-[10px] font-medium inline-flex items-center gap-1.5 transition-all cursor-pointer ${
              active
                ? "bg-[var(--bg-surface)] text-[var(--maroon-700)] dark:text-[#F0C97C] shadow-xs border border-[var(--border-hairline)]"
                : "text-[var(--text-muted)] hover:text-[var(--text-primary)] border border-transparent"
            }`}
          >
            <span>{opt.label}</span>
            {typeof opt.count === "number" && (
              <span className="text-[11px] font-mono tabular-nums opacity-75">{opt.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/* ============================================================================
 * 3. AnimatedTabs — accessible tablist with slim maroon/gold active bar
 * ========================================================================== */
export function AnimatedTabs<T extends string>({
  tabs,
  value,
  onChange,
  ariaLabel,
  disabled=false,
}: {
  tabs: Array<{ id: T; label: string; badge?: string | number }>;
  value: T;
  onChange: (id: T) => void;
  ariaLabel: string;
  disabled?:boolean;
}) {
  const tabRefs=useRef<Array<HTMLButtonElement|null>>([]);
  const handleKeyDown = (e: React.KeyboardEvent, i: number) => {
    if(disabled||!tabs.length)return;
    const next=e.key==='ArrowRight'?(i+1)%tabs.length:e.key==='ArrowLeft'?(i-1+tabs.length)%tabs.length:e.key==='Home'?0:e.key==='End'?tabs.length-1:null;
    if(next===null)return;
    e.preventDefault();onChange(tabs[next].id);tabRefs.current[next]?.focus();
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="flex items-center gap-1 border-b border-[var(--border-hairline)] overflow-x-auto"
    >
      {tabs.map((tab, i) => {
        const active = tab.id === value;
        return (
          <button
            key={tab.id}
            ref={node=>{tabRefs.current[i]=node;}}
            type="button"
            disabled={disabled}
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, i)}
            className={`relative px-3.5 py-2.5 text-xs font-semibold whitespace-nowrap inline-flex items-center gap-2 transition-colors cursor-pointer ${
              active
                ? "text-[var(--maroon-700)] dark:text-[#F0C97C]"
                : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            }`}
          >
            <span>{tab.label}</span>
            {tab.badge !== undefined && (
              <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                {tab.badge}
              </span>
            )}
            <span
              aria-hidden="true"
              className={`absolute bottom-0 left-2 right-2 h-0.5 rounded-full transition-all duration-200 ${
                active
                  ? "bg-[var(--maroon-700)] dark:bg-[#D3A761] opacity-100 scale-x-100"
                  : "bg-transparent opacity-0 scale-x-50"
              }`}
            />
          </button>
        );
      })}
    </div>
  );
}

/* ============================================================================
 * 4. GoldRangeSlider — keyboard-operable slider with maroon fill + gold thumb
 * ========================================================================== */
export function GoldRangeSlider({
  label,
  description,
  value,
  min,
  max,
  step = 1,
  unit = "",
  formatValue,
  onChange,
}: {
  label: string;
  description?: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  unit?: string;
  formatValue?: (v: number) => string;
  onChange: (val: number) => void;
}) {
  const id = useId();
  const pct = max > min ? Math.max(0, Math.min(100, ((value - min) / (max - min)) * 100)) : 0;
  const shown = formatValue ? formatValue(value) : `${value}${unit}`;

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between gap-3">
        <div>
          <label htmlFor={id} className="text-xs font-semibold text-[var(--text-primary)] block">
            {label}
          </label>
          {description && (
            <p className="text-[11px] text-[var(--text-muted)] mt-0.5">{description}</p>
          )}
        </div>
        <span className="text-sm font-mono font-semibold tabular-nums text-[var(--maroon-700)] dark:text-[#F0C97C] shrink-0">
          {shown}
        </span>
      </div>
      <input
        id={id}
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={value}
        aria-valuetext={shown}
        className="gold-slider"
        style={{
          background: `linear-gradient(90deg, #6D0E16 0%, #D3A761 ${pct}%, var(--border-strong) ${pct}%, var(--border-strong) 100%)`,
        }}
      />
      <div className="flex items-center justify-between text-[10px] font-mono text-[var(--text-muted)] tabular-nums">
        <span>{formatValue ? formatValue(min) : `${min}${unit}`}</span>
        <span>{formatValue ? formatValue(max) : `${max}${unit}`}</span>
      </div>
    </div>
  );
}

/* ============================================================================
 * 5. ToggleSwitch — accessible ARIA switch with maroon active track
 * ========================================================================== */
export function ToggleSwitch({
  label,
  description,
  checked,
  onChange,
  disabled = false,
}: {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex items-center justify-between gap-4 py-1.5">
      <div className="min-w-0">
        <label htmlFor={id} className="text-xs font-semibold text-[var(--text-primary)] block cursor-pointer">
          {label}
        </label>
        {description && (
          <p className="text-[11px] text-[var(--text-muted)] mt-0.5">{description}</p>
        )}
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer disabled:opacity-50 ${
          checked
            ? "bg-[var(--maroon-700)] border-[var(--maroon-800)]"
            : "bg-[var(--bg-subtle)] border-[var(--border-strong)]"
        }`}
      >
        <span
          aria-hidden="true"
          className={`inline-block h-4 w-4 rounded-full transition-transform ${
            checked
              ? "translate-x-5.5 bg-[#F0C97C] shadow-xs"
              : "translate-x-1 bg-[var(--text-muted)]"
          }`}
        />
      </button>
    </div>
  );
}

/* ============================================================================
 * 6. Tooltip — lightweight accessible hover/focus tooltip
 * ========================================================================== */
export function Tooltip({
  content,
  children,
}: {
  content: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const tipId = useId();
  return (
    <span
      className="relative inline-flex items-center"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
    >
      <span aria-describedby={open ? tipId : undefined}>{children}</span>
      {open && (
        <span
          id={tipId}
          role="tooltip"
          className="pointer-events-none absolute bottom-full left-1/2 -translate-x-1/2 mb-2 z-50 w-max max-w-xs px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-[#1C1715] text-[#FAF8F5] border border-[rgba(240,201,124,0.22)] shadow-lg animate-fade-in"
        >
          {content}
        </span>
      )}
    </span>
  );
}

/* ============================================================================
 * 7. Popover — accessible click-toggle popover with Esc and outside-click close
 * ========================================================================== */
export function Popover({
  trigger,
  children,
  align = "right",
}: {
  trigger: React.ReactNode;
  children: React.ReactNode;
  align?: "left" | "right";
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div ref={rootRef} className="relative inline-flex">
      <div onClick={() => setOpen((o) => !o)}>{trigger}</div>
      {open && (
        <div
          className={`absolute top-full mt-2 z-50 min-w-[240px] surface-card p-3.5 animate-fade-in ${
            align === "right" ? "right-0" : "left-0"
          }`}
          style={{ boxShadow: "var(--shadow-elevated)" }}
        >
          {children}
        </div>
      )}
    </div>
  );
}

/* ============================================================================
 * 8. ToastProvider & useToast — subtle non-blocking feedback toasts
 * ========================================================================== */
export interface ToastMessage {
  id: string;
  tone: "success" | "warning" | "danger" | "info";
  title: string;
  detail?: string;
}

const ToastContext = createContext<{
  pushToast: (msg: Omit<ToastMessage, "id">) => void;
}>({ pushToast: () => {} });

export function useToast() {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback((msg: Omit<ToastMessage, "id">) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { ...msg, id }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        role="status"
        aria-live="polite"
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-2"
      >
        {toasts.map((t) => {
          const Icon =
            t.tone === "success"
              ? CheckCircle2
              : t.tone === "warning"
              ? AlertTriangle
              : t.tone === "danger"
              ? AlertCircle
              : Info;
          const colorVar =
            t.tone === "success"
              ? "var(--sem-success-text)"
              : t.tone === "warning"
              ? "var(--sem-warning-text)"
              : t.tone === "danger"
              ? "var(--sem-danger-text)"
              : "var(--sem-info-text)";
          return (
            <div
              key={t.id}
              className="pointer-events-auto surface-card px-3.5 py-3 flex items-start gap-2.5 animate-fade-in"
              style={{ boxShadow: "var(--shadow-elevated)" }}
            >
              <Icon className="w-4 h-4 shrink-0 mt-0.5" style={{ color: colorVar }} />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-[var(--text-primary)]">{t.title}</div>
                {t.detail && (
                  <div className="text-[11px] text-[var(--text-muted)] mt-0.5 break-words">
                    {t.detail}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(t.id)}
                aria-label="Dismiss notification"
                className="p-0.5 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

/* ============================================================================
 * 9. Skeleton — warm neutral shimmer placeholder
 * ========================================================================== */
export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return <div aria-hidden="true" className={`skeleton-shimmer rounded-lg ${className}`} />;
}

/* ============================================================================
 * 10. PostureScoreRing — SVG radial progress ring with gold highlight arc
 * ========================================================================== */
export function PostureScoreRing({
  score,
  measured,
  size = 128,
}: {
  score: number | null;
  measured: boolean;
  size?: number;
}) {
  const strokeWidth = 9;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = measured && score !== null ? Math.max(0, Math.min(100, score)) : 0;
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
      aria-label={measured && score !== null ? `Security posture score ${score} out of 100` : "No scans measured yet"}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <defs>
          <linearGradient id="wardenGoldArc" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#F0C97C" />
            <stop offset="55%" stopColor="#D3A761" />
            <stop offset="100%" stopColor="#B4863C" />
          </linearGradient>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(240, 201, 124, 0.16)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="url(#wardenGoldArc)"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 320ms ease-out" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        {measured && score !== null ? (
          <>
            <AnimatedNumber
              value={score}
              className="text-3xl font-bold tracking-tight text-[#FAF8F5]"
            />
            <span className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#F0C97C] mt-0.5">
              / 100
            </span>
          </>
        ) : (
          <>
            <span className="text-2xl font-semibold font-mono text-[#F0C97C]">—</span>
            <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-[#D4CBC3] mt-0.5">
              Unmeasured
            </span>
          </>
        )}
      </div>
    </div>
  );
}

/* ============================================================================
 * 11. PipelineStepper — clean multi-stage rail with maroon & gold accents
 * ========================================================================== */
export function PipelineStepper({
  steps,
}: {
  steps: Array<{
    id: string;
    label: string;
    status: "complete" | "active" | "pending" | "error";
    detail?: string;
  }>;
}) {
  return (
    <ol className="grid grid-cols-2 sm:grid-cols-4 gap-3" aria-label="Pipeline stages">
      {steps.map((s, idx) => {
        const isDone = s.status === "complete";
        const isActive = s.status === "active";
        const isErr = s.status === "error";
        return (
          <li
            key={s.id}
            className="surface-subtle px-3 py-2.5 flex flex-col gap-1"
            style={
              isActive
                ? { borderColor: "var(--gold-500)" }
                : isErr
                ? { borderColor: "var(--sem-danger)" }
                : undefined
            }
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-mono uppercase tracking-wider text-[var(--text-muted)] tabular-nums">
                0{idx + 1}
              </span>
              <span
                className="text-[10px] font-semibold uppercase tracking-wide"
                style={{
                  color: isDone
                    ? "var(--sem-success-text)"
                    : isActive
                    ? "var(--gold-text-aa)"
                    : isErr
                    ? "var(--sem-danger-text)"
                    : "var(--text-muted)",
                }}
              >
                {s.status}
              </span>
            </div>
            <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
              {s.label}
            </div>
            {s.detail && (
              <div className="text-[11px] text-[var(--text-muted)] truncate">{s.detail}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/* ============================================================================
 * 12. EmptyStateIllustration — minimal geometric SVG in warm neutral + gold
 * ========================================================================== */
export function EmptyStateIllustration({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="py-10 px-6 flex flex-col items-center justify-center text-center">
      <svg
        width="76"
        height="76"
        viewBox="0 0 76 76"
        fill="none"
        aria-hidden="true"
        className="mb-4"
      >
        <rect
          x="10"
          y="14"
          width="56"
          height="48"
          rx="12"
          stroke="var(--border-strong)"
          strokeWidth="1.5"
          fill="var(--bg-subtle)"
        />
        <path
          d="M22 30H54M22 40H44M22 50H36"
          stroke="var(--text-muted)"
          strokeOpacity="0.45"
          strokeWidth="1.75"
          strokeLinecap="round"
        />
        <circle cx="54" cy="48" r="10" fill="var(--bg-surface)" stroke="#D3A761" strokeWidth="1.75" />
        <path
          d="M54 43.5V48.5L57 50.5"
          stroke="#6D0E16"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <div className="text-sm font-semibold text-[var(--text-primary)]">{title}</div>
      <p className="text-xs text-[var(--text-muted)] max-w-sm mt-1 leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/* ============================================================================
 * 13. SparklineAreaChart — refined SVG area chart with maroon stroke + gold points
 * ========================================================================== */
export function SparklineAreaChart({
  data,
  height = 176,
}: {
  data: Array<{ label: string; value: number; subtitle?: string }>;
  height?: number;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const width = 560;
  const pad = { top: 18, right: 16, bottom: 26, left: 32 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  if (data.length === 0) {
    return (
      <EmptyStateIllustration
        title="No measured scan trend yet"
        description="Run a scan against an inert fixture or local model artifact to plot verified finding counts over time."
      />
    );
  }

  const maxVal = Math.max(4, ...data.map((d) => d.value));
  const points = data.map((d, i) => {
    const x =
      data.length === 1
        ? pad.left + plotW / 2
        : pad.left + (i / (data.length - 1)) * plotW;
    const y = pad.top + plotH - (d.value / maxVal) * plotH;
    return { x, y, ...d };
  });

  const linePath = points
    .map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(" ");
  const areaPath =
    points.length > 1
      ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} Z`
      : "";

  const yTicks = [0, Math.round(maxVal / 2), maxVal];
  const activePoint = hoverIdx !== null ? points[hoverIdx] : null;

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto overflow-visible"
        role="img"
        aria-label="Measured findings per scan trend chart"
      >
        <defs>
          <linearGradient id="wardenAreaFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#D3A761" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#6D0E16" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {yTicks.map((t, i) => {
          const y = pad.top + plotH - (t / maxVal) * plotH;
          return (
            <g key={i}>
              <line
                x1={pad.left}
                x2={width - pad.right}
                y1={y}
                y2={y}
                stroke="var(--border-hairline)"
                strokeWidth="1"
              />
              <text
                x={pad.left - 8}
                y={y + 3}
                textAnchor="end"
                fontSize="10"
                fill="var(--text-muted)"
                className="font-mono tabular-nums"
              >
                {t}
              </text>
            </g>
          );
        })}

        {areaPath && <path d={areaPath} fill="url(#wardenAreaFill)" />}
        {points.length > 1 && (
          <path
            d={linePath}
            fill="none"
            stroke="#6D0E16"
            className="dark:stroke-[#D3A761]"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}

        {points.map((p, i) => (
          <g
            key={i}
            onMouseEnter={() => setHoverIdx(i)}
            onMouseLeave={() => setHoverIdx(null)}
            className="cursor-pointer"
          >
            <circle cx={p.x} cy={p.y} r="10" fill="transparent" />
            <circle
              cx={p.x}
              cy={p.y}
              r={hoverIdx === i ? 5 : 3.5}
              fill={hoverIdx === i ? "#6D0E16" : "#D3A761"}
              stroke="var(--bg-surface)"
              strokeWidth="1.5"
            />
            {(i === 0 || i === points.length - 1 || i === Math.floor(points.length / 2)) && (
              <text
                x={p.x}
                y={height - 6}
                textAnchor="middle"
                fontSize="10"
                fill="var(--text-muted)"
                className="font-mono"
              >
                {p.label}
              </text>
            )}
          </g>
        ))}
      </svg>

      {activePoint && (
        <div className="mt-1 flex items-center justify-between text-[11px] font-mono text-[var(--text-muted)] px-1">
          <span>{activePoint.label}</span>
          <span className="text-[var(--text-primary)] font-semibold tabular-nums">
            {activePoint.value} finding(s){activePoint.subtitle ? ` · ${activePoint.subtitle}` : ""}
          </span>
        </div>
      )}
    </div>
  );
}
