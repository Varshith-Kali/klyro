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
    const onOutside = (e: Event) => {
      const target = e.target as Node | null;
      if (target && refs.some((r) => r.current && r.current.contains(target))) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("pointerdown", onOutside);
    document.addEventListener("focusin", onOutside);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onOutside);
      document.removeEventListener("focusin", onOutside);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, onClose, refs]);
}

function nextEnabled(options: DropdownOption[], start: number, step: number) {
  for (let offset = 1; offset <= options.length; offset++) {
    const index = (start + step * offset + options.length) % options.length;
    if (!options[index].disabled) return index;
  }
  return -1;
}

function useKeepOptionVisible(open: boolean, listboxId: string, index: number) {
  useEffect(() => {
    if (open && index >= 0) {
      document.getElementById(`${listboxId}-opt-${index}`)?.scrollIntoView({ block: "nearest" });
    }
  }, [open, listboxId, index]);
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
  useKeepOptionVisible(open, listboxId, activeIndex);

  const selected = useMemo(() => options.find((o) => o.value === value) || null, [options, value]);

  useOutsideDismiss([triggerRef, menuRef], open, () => setOpen(false));

  const openMenu = () => {
    if (disabled) return;
    const selectedIndex = options.findIndex((o) => o.value === value && !o.disabled);
    const idx = selectedIndex >= 0 ? selectedIndex : nextEnabled(options, -1, 1);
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
      setActiveIndex((prev) => nextEnabled(options, prev, 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => nextEnabled(options, prev < 0 ? 0 : prev, -1));
    } else if (e.key === "Home") {
      e.preventDefault();
      setActiveIndex(nextEnabled(options, -1, 1));
    } else if (e.key === "End") {
      e.preventDefault();
      setActiveIndex(nextEnabled(options, 0, -1));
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
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={open && options[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined}
        disabled={disabled}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className="picker-trigger w-full inline-flex items-center justify-between gap-3 text-left"
      >
        <span className="min-w-0 truncate font-medium" title={selected?.label}>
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
          className={`picker-menu absolute inset-x-0 z-50 panel-scroll ${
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
                  data-active={isActive}
                  onMouseEnter={() => { if (!opt.disabled) setActiveIndex(idx); }}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commit(opt)}
                  className="picker-option"
                >
                  <div className="min-w-0">
                    <div className="break-words">{opt.label}</div>
                    {opt.hint && (
                      <div className="picker-hint">{opt.hint}</div>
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
  useKeepOptionVisible(open, listboxId, activeIndex);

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
      <div className="picker-trigger flex items-center gap-2" data-open={open}>
        <Search className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-label={ariaLabel}
          aria-expanded={open}
          aria-controls={open ? listboxId : undefined}
          aria-activedescendant={open && filtered[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined}
          aria-autocomplete="list"
          value={open ? query : selected?.label || ""}
          placeholder={placeholder}
          onFocus={() => {
            setOpen(true);
            setActiveIndex(nextEnabled(options, -1, 1));
          }}
          onChange={(e) => {
            setQuery(e.target.value);
            setOpen(true);
            setActiveIndex(-1);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setOpen(true);
              setActiveIndex((p) => nextEnabled(filtered, open ? p : -1, 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setActiveIndex((p) => nextEnabled(filtered, open && p >= 0 ? p : 0, -1));
            } else if (e.key === "Enter" && open && filtered[activeIndex]) {
              e.preventDefault();
              commit(filtered[activeIndex]);
            } else if (e.key === "Escape") {
              setOpen(false);
              setQuery("");
            }
          }}
          className="w-full min-w-0 bg-transparent outline-none text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
        />
        <ChevronDown className={`w-3.5 h-3.5 text-[var(--text-muted)] shrink-0 ${open ? "rotate-180" : ""}`} />
      </div>

      {open && (
        <div
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className={`picker-menu absolute inset-x-0 z-50 panel-scroll ${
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
                  id={`${listboxId}-opt-${idx}`}
                  role="option"
                  aria-selected={isSelected}
                  aria-disabled={opt.disabled}
                  data-active={idx === activeIndex}
                  onMouseEnter={() => { if (!opt.disabled) setActiveIndex(idx); }}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => commit(opt)}
                  className="picker-option"
                >
                  <div className="min-w-0">
                    <div className="break-words">{opt.label}</div>
                    {opt.hint && <div className="picker-hint">{opt.hint}</div>}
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
        className="picker-trigger inline-flex items-center gap-2"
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
          className={`picker-menu absolute z-50 min-w-full w-52 panel-scroll ${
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
                aria-disabled={opt.disabled}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => { if (!opt.disabled) toggle(opt.value); }}
                className="picker-option justify-start!"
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
          className={`picker-menu absolute right-0 z-50 min-w-[190px] ${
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
          className="picker-menu z-50 min-w-[190px]"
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
