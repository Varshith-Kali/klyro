import React, { useEffect, useMemo, useState } from "react";
import { Search, ArrowRight, Moon, Sun } from "lucide-react";

export interface CommandItem {
  id: string;
  label: string;
  section: string;
  onSelect: () => void;
}

export function CommandPalette({
  open,
  onClose,
  items,
  darkMode,
  onToggleTheme,
}: {
  open: boolean;
  onClose: () => void;
  items: CommandItem[];
  darkMode: boolean;
  onToggleTheme: () => void;
}) {
  const [query, setQuery] = useState("");
  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  const allItems = useMemo(() => {
    const themeItem: CommandItem = {
      id: "toggle-theme",
      label: darkMode ? "Switch to Light Appearance" : "Switch to Dark Appearance",
      section: "Preferences",
      onSelect: () => {
        onToggleTheme();
        onClose();
      },
    };
    const combined = [...items, themeItem];
    if (!query.trim()) return combined;
    const q = query.toLowerCase();
    return combined.filter(
      (i) => i.label.toLowerCase().includes(q) || i.section.toLowerCase().includes(q),
    );
  }, [items, query, darkMode, onToggleTheme, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-24 px-4 bg-black/35 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div className="w-full max-w-lg surface-card shadow-2xl overflow-hidden" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-[var(--border-hairline)]">
          <Search className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to screen, scan, or action..."
            className="w-full bg-transparent text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
          />
          <kbd className="text-[11px] font-mono text-[var(--text-muted)]">ESC</kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {allItems.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">No matching commands.</div>
          ) : (
            allItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  item.onSelect();
                  onClose();
                }}
                className="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-left text-sm text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {item.id === "toggle-theme" ? (
                    darkMode ? <Sun className="w-4 h-4 text-[var(--text-muted)] shrink-0" /> : <Moon className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  ) : (
                    <ArrowRight className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                  )}
                  <span className="truncate">{item.label}</span>
                </div>
                <span className="text-xs text-[var(--text-muted)] shrink-0">{item.section}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
