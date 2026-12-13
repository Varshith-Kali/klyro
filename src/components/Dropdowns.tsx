import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Search, X } from "lucide-react";

export interface DropdownOption {
  value: string;
  label: string;
  hint?: string;
  disabled?: boolean;
}

function useOutsideDismiss(
  refs: Array<React.RefObject<HTMLElement | null>>,
  open: boolean,
  onClose: () => void,
) {
  useEffect(() => {
    if (!open) return;
    const onPointer = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (target && refs.some((r) => r.current && r.current.contains(target))) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, onClose, refs]);
}

function useVerticalFlip(triggerRef: React.RefObject<HTMLElement | null>, open: boolean): "bottom" | "top" {
  const [placement, setPlacement] = useState<"bottom" | "top">("bottom");
  useEffect(() => {
    if (!open || !triggerRef.current) return;
    const rect = triggerRef.current.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    setPlacement(spaceBelow < 260 && spaceAbove > spaceBelow ? "top" : "bottom");
  }, [open, triggerRef]);
  return placement;
}

/**
 * Accessible custom Select replacing native <select>.
 * Supports keyboard navigation (ArrowUp/Down/Home/End/Enter/Space/Escape),
 * single-character typeahead, collision flipping, and focus return.
 */
export function Select({
  value,
  onChange,
  options,
  placeholder = "Select option…",
  ariaLabel,
  className = "",
  disabled = false,
}: {
  value: string;
  onChange: (value: string) => void;
  options: DropdownOption[];
  placeholder?: string;
  ariaLabel: string;
  className?: string;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState<number>(0);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();
  const placement = useVerticalFlip(triggerRef, open);

  const selected = useMemo(() => options.find((o) => o.value === value) || null, [options, value]);

  useOutsideDismiss([triggerRef, menuRef], open, () => setOpen(false));

  const openMenu = () => {
    if (disabled) return;
    const idx = Math.max(0, options.findIndex((o) => o.value === value && !o.disabled));
    setActiveIndex(idx);
    setOpen(true);
  };

  const commit = (opt: DropdownOption) => {
    if (opt.disabled) return;
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (disabled) return;
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openMenu();
      }
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % Math.max(1, options.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + options.length) % Math.max(1, options.length));
    } else if (e.key === "Home") {
      e.preventDefault();
      setActiveIndex(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setActiveIndex(Math.max(0, options.length - 1));
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (options[activeIndex]) commit(options[activeIndex]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ch = e.key.toLowerCase();
      const match = options.findIndex((o) => !o.disabled && o.label.toLowerCase().startsWith(ch));
      if (match >= 0) setActiveIndex(match);
    }
  };

  return (
    <div className={`relative inline-block ${className}`}>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-activedescendant={open && options[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined}
        disabled={disabled}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className="w-full inline-flex items-center justify-between gap-2 px-3 py-1.5 text-xs rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-50 cursor-pointer"
      >
        <span className="truncate font-medium">
          {selected ? selected.label : <span className="text-[var(--text-muted)]">{placeholder}</span>}
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 shrink-0 text-[var(--text-muted)] transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>

      {open && (
        <div
          ref={menuRef}
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className={`absolute z-50 min-w-full max-w-[360px] max-h-64 overflow-y-auto panel-scroll rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[var(--shadow-elevated)] animate-fade-in ${
            placement === "top" ? "bottom-full mb-1.5" : "top-full mt-1.5"
          }`}
        >
          {options.length === 0 ? (
            <div className="px-3 py-2 text-xs text-[var(--text-muted)]">No options available</div>
          ) : (
            options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isActive = idx === activeIndex;
              return (
                <div
                  key={opt.value}
                  id={`${listboxId}-opt-${idx}`}
                  role="option"
                  aria-selected={isSelected}
                  aria-disabled={opt.disabled}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    commit(opt);
                  }}
                  className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs cursor-pointer ${
                    opt.disabled
                      ? "opacity-45 cursor-not-allowed"
                      : isActive
                        ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                  } ${isSelected ? "font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C]" : ""}`}
                >
                  <div className="min-w-0">
                    <div className="truncate">{opt.label}</div>
                    {opt.hint && (
                      <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">{opt.hint}</div>
                    )}
                  </div>
                  {isSelected && <Check className="w-3.5 h-3.5 shrink-0 text-[var(--maroon-700)] dark:text-[#D3A761]" />}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Searchable Combobox for large option lists (snapshots, scans, repositories).
 */
export function Combobox({
  value,
  onChange,
  options,
  placeholder = "Search and select…",
  ariaLabel,
  className = "",
}: {
  value: string;
  onChange: (value: string) => void;
  options: DropdownOption[];
  placeholder?: string;
  ariaLabel: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listboxId = useId();
  const placement = useVerticalFlip(containerRef, open);

  const selected = useMemo(() => options.find((o) => o.value === value) || null, [options, value]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) => o.label.toLowerCase().includes(q) || (o.hint || "").toLowerCase().includes(q),
    );
  }, [options, query]);

  useOutsideDismiss([containerRef], open, () => {
    setOpen(false);
    setQuery("");
  });

  const commit = (opt: DropdownOption) => {
    if (opt.disabled) return;
    onChange(opt.value);
    setOpen(false);
    setQuery("");
  };

  return (
    <div ref={containerRef} className={`relative inline-block ${className}`}>
      <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] text-xs">
        <Search className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-label={ariaLabel}
          aria-expanded={open}
          aria-controls={listboxId}
          aria-autocomplete="list"
          value={open ? query : selected?.label || ""}
          placeholder={placeholder}
          onFocus={() => {
            setOpen(true);
            setActiveIndex(0);
          }}
          onChange={(e) => {
            setQuery(e.target.value);
            setOpen(true);
            setActiveIndex(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setOpen(true);
              setActiveIndex((p) => (p + 1) % Math.max(1, filtered.length));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setActiveIndex((p) => (p - 1 + filtered.length) % Math.max(1, filtered.length));
            } else if (e.key === "Enter" && open && filtered[activeIndex]) {
              e.preventDefault();
              commit(filtered[activeIndex]);
            } else if (e.key === "Escape") {
              setOpen(false);
              setQuery("");
            }
          }}
          className="w-full min-w-[140px] bg-transparent outline-none text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
        />
        <ChevronDown className={`w-3.5 h-3.5 text-[var(--text-muted)] shrink-0 ${open ? "rotate-180" : ""}`} />
      </div>

      {open && (
        <div
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className={`absolute z-50 min-w-full max-w-[380px] max-h-64 overflow-y-auto panel-scroll rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[var(--shadow-elevated)] animate-fade-in ${
            placement === "top" ? "bottom-full mb-1.5" : "top-full mt-1.5"
          }`}
        >
          {filtered.length === 0 ? (
            <div className="px-3 py-2 text-xs text-[var(--text-muted)]">No matches for "{query}"</div>
          ) : (
            filtered.map((opt, idx) => {
              const isSelected = opt.value === value;
              return (
                <div
                  key={opt.value}
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    commit(opt);
                  }}
                  className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs cursor-pointer ${
                    idx === activeIndex ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]" : "text-[var(--text-secondary)]"
                  } ${isSelected ? "font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C]" : ""}`}
                >
                  <div className="min-w-0">
                    <div className="truncate">{opt.label}</div>
                    {opt.hint && <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">{opt.hint}</div>}
                  </div>
                  {isSelected && <Check className="w-3.5 h-3.5 shrink-0 text-[var(--maroon-700)] dark:text-[#D3A761]" />}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}

/**
 * MultiSelect with removable selection chips and checkbox listbox.
 */
export function MultiSelect({
  values,
  onChange,
  options,
  placeholder = "Filter…",
  ariaLabel,
  className = "",
}: {
  values: string[];
  onChange: (next: string[]) => void;
  options: DropdownOption[];
  placeholder?: string;
  ariaLabel: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();
  const placement = useVerticalFlip(triggerRef, open);

  useOutsideDismiss([triggerRef, menuRef], open, () => setOpen(false));

  const toggle = (val: string) => {
    if (values.includes(val)) onChange(values.filter((v) => v !== val));
    else onChange([...values, val]);
  };

  return (
    <div className={`relative inline-block ${className}`}>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        onClick={() => setOpen((o) => !o)}
        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
      >
        {values.length === 0 ? (
          <span className="text-[var(--text-muted)]">{placeholder}</span>
        ) : (
          <span className="inline-flex items-center gap-1 flex-wrap max-w-[240px]">
            {values.slice(0, 2).map((v) => {
              const label = options.find((o) => o.value === v)?.label || v;
              return (
                <span
                  key={v}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-[var(--bg-subtle)] text-[11px] font-medium text-[var(--text-primary)]"
                >
                  {label}
                  <span
                    role="button"
                    tabIndex={0}
                    aria-label={`Remove ${label}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggle(v);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        e.stopPropagation();
                        toggle(v);
                      }
                    }}
                    className="hover:text-[var(--maroon-700)] dark:hover:text-[#F0C97C]"
                  >
                    <X className="w-2.5 h-2.5" />
                  </span>
                </span>
              );
            })}
            {values.length > 2 && (
              <span className="text-[11px] font-mono text-[var(--text-muted)]">+{values.length - 2}</span>
            )}
          </span>
        )}
        <ChevronDown className={`w-3.5 h-3.5 text-[var(--text-muted)] shrink-0 ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div
          ref={menuRef}
          id={listboxId}
          role="listbox"
          aria-multiselectable="true"
          aria-label={ariaLabel}
          className={`absolute z-50 min-w-[210px] max-h-64 overflow-y-auto panel-scroll rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[var(--shadow-elevated)] animate-fade-in ${
            placement === "top" ? "bottom-full mb-1.5" : "top-full mt-1.5"
          }`}
        >
          {values.length > 0 && (
            <button
              type="button"
              onClick={() => onChange([])}
              className="w-full text-left px-2.5 py-1 text-[11px] text-[var(--maroon-700)] dark:text-[#F0C97C] hover:bg-[var(--bg-subtle)] rounded-lg mb-1 cursor-pointer"
            >
              Clear selection ({values.length})
            </button>
          )}
          {options.map((opt) => {
            const checked = values.includes(opt.value);
            return (
              <div
                key={opt.value}
                role="option"
                aria-selected={checked}
                onMouseDown={(e) => {
                  e.preventDefault();
                  toggle(opt.value);
                }}
                className={`flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs cursor-pointer hover:bg-[var(--bg-subtle)] ${
                  checked ? "font-semibold text-[var(--text-primary)]" : "text-[var(--text-secondary)]"
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded flex items-center justify-center border ${
                    checked
                      ? "bg-[var(--maroon-700)] border-[var(--maroon-700)] text-white"
                      : "border-[var(--border-strong)]"
                  }`}
                >
                  {checked && <Check className="w-2.5 h-2.5" />}
                </span>
                <span className="truncate">{opt.label}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export interface MenuActionItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onSelect: () => void;
}

/**
 * Accessible popover ActionMenu (`role="menu"` / `role="menuitem"`).
 */
export function ActionMenu({
  label,
  items,
  triggerIcon,
}: {
  label: string;
  items: MenuActionItem[];
  triggerIcon?: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();
  const placement = useVerticalFlip(triggerRef, open);

  useOutsideDismiss([triggerRef, menuRef], open, () => setOpen(false));

  return (
    <div className="relative inline-block">
      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((o) => !o)}
        className="btn-neutral px-3 py-1.5 text-xs inline-flex items-center gap-1.5 cursor-pointer"
      >
        {triggerIcon}
        <span>{label}</span>
        <ChevronDown className={`w-3.5 h-3.5 text-[var(--text-muted)] ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          className={`absolute right-0 z-50 min-w-[190px] rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[var(--shadow-elevated)] animate-fade-in ${
            placement === "top" ? "bottom-full mb-1.5" : "top-full mt-1.5"
          }`}
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              onClick={() => {
                setOpen(false);
                item.onSelect();
              }}
              className={`w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-left cursor-pointer disabled:opacity-45 ${
                item.danger
                  ? "text-[var(--sem-danger-text)] hover:bg-[var(--sem-danger-bg)]"
                  : "text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Accessible ContextMenu (right-click or Shift+F10).
 */
export function ContextMenu({
  items,
  children,
}: {
  items: MenuActionItem[];
  children: React.ReactNode;
}) {
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  useOutsideDismiss([menuRef], Boolean(pos), () => setPos(null));

  return (
    <div
      onContextMenu={(e) => {
        e.preventDefault();
        setPos({
          x: Math.min(e.clientX, window.innerWidth - 210),
          y: Math.min(e.clientY, window.innerHeight - 180),
        });
      }}
      onKeyDown={(e) => {
        if (e.shiftKey && e.key === "F10") {
          e.preventDefault();
          const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
          setPos({ x: rect.left + 12, y: rect.bottom + 4 });
        }
      }}
    >
      {children}
      {pos && (
        <div
          ref={menuRef}
          role="menu"
          style={{ position: "fixed", left: pos.x, top: pos.y }}
          className="z-50 min-w-[190px] rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[var(--shadow-elevated)] animate-fade-in"
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              onClick={() => {
                setPos(null);
                item.onSelect();
              }}
              className={`w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-left cursor-pointer disabled:opacity-45 ${
                item.danger
                  ? "text-[var(--sem-danger-text)] hover:bg-[var(--sem-danger-bg)]"
                  : "text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
