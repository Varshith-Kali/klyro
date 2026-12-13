import React from "react";
import { X, Keyboard } from "lucide-react";

const SHORTCUTS = [
  { keys: "⌘ K / Ctrl K", description: "Open global command palette & search" },
  { keys: "?", description: "Open or close keyboard shortcuts help" },
  { keys: "Escape", description: "Close open modals, drawers, or palette" },
  { keys: "1 – 9", description: "Jump directly between console screens (when not typing)" },
];

export function ShortcutsModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md surface-card p-6 space-y-4 shadow-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Keyboard className="w-4 h-4 text-[var(--accent)]" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Keyboard Shortcuts</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close shortcuts modal"
            className="p-1 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="divide-y divide-[var(--border-hairline)] text-xs">
          {SHORTCUTS.map((s) => (
            <div key={s.keys} className="py-2.5 flex items-center justify-between gap-4">
              <span className="text-[var(--text-secondary)]">{s.description}</span>
              <kbd className="px-2 py-0.5 rounded-md font-mono text-[11px] bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)] whitespace-nowrap">
                {s.keys}
              </kbd>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
