import React from "react";
import { EmptyStateIllustration, SparklineAreaChart } from "./ui";

interface BarPoint {
  label: string;
  value: number;
  sublabel?: string;
}

export function HorizontalBarChart({
  data,
  unit,
  emptyLabel = "No measured data yet",
}: {
  data: BarPoint[];
  unit: string;
  emptyLabel?: string;
}) {
  if (data.length === 0) {
    return (
      <EmptyStateIllustration
        title={emptyLabel}
        description="Execute a hardware benchmark or scan run to record real measured values."
      />
    );
  }
  const maxVal = Math.max(...data.map((d) => d.value), 0.001);

  return (
    <div className="space-y-3.5">
      {data.map((item) => {
        const pct = Math.max(2, Math.min(100, (item.value / maxVal) * 100));
        return (
          <div key={item.label} className="space-y-1.5">
            <div className="flex items-baseline justify-between gap-4 text-xs">
              <span className="font-medium text-[var(--text-primary)] truncate">
                {item.label}
                {item.sublabel ? (
                  <span className="ml-2 font-normal text-[var(--text-muted)]">{item.sublabel}</span>
                ) : null}
              </span>
              <span className="font-mono tabular-nums text-[var(--text-secondary)] shrink-0">
                {item.value.toFixed(2)} {unit}
              </span>
            </div>
            <div className="h-2 w-full rounded-full bg-[var(--bg-subtle)] overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-200"
                style={{
                  width: `${pct}%`,
                  background: "linear-gradient(90deg, #6D0E16 0%, #D3A761 100%)",
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function FindingsTrendSparkline({
  points,
}: {
  points: Array<{ scan_id: string; findings: number; verdict: string }>;
}) {
  return (
    <SparklineAreaChart
      data={points.map((p) => ({
        label: p.scan_id.slice(0, 8),
        value: p.findings,
        subtitle: p.verdict,
      }))}
    />
  );
}
