import React from "react";
import { X, Bell, Check } from "lucide-react";
import { formatShortTime, type NotificationItemRecord } from "../api/client";

export function NotificationsDrawer({
  open,
  notifications,
  onClose,
  onMarkRead,
}: {
  open: boolean;
  notifications: NotificationItemRecord[];
  onClose: () => void;
  onMarkRead: (id: string) => void;
}) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/30 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Notifications center"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md h-full bg-[var(--bg-surface)] border-l border-[var(--border-hairline)] flex flex-col shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 h-14 border-b border-[var(--border-hairline)] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Bell className="w-4 h-4 text-[var(--accent)]" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Notifications ({notifications.filter((n) => !n.read).length} unread)
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close notifications"
            className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-hairline)]">
          {notifications.length === 0 ? (
            <div className="p-10 text-center text-xs text-[var(--text-muted)] space-y-1.5">
              <div className="text-sm text-[var(--text-secondary)]">No alerts yet</div>
              <div>Policy gate failures, scheduled model drift alerts, and webhook delivery errors appear here.</div>
            </div>
          ) : (
            notifications.map((n) => (
              <div
                key={n.notification_id}
                className={`p-4 space-y-1.5 text-xs ${n.read ? "opacity-65" : "bg-[var(--bg-subtle)]/40"}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span
                        className={`font-mono text-[10px] uppercase font-semibold ${
                          n.severity === "critical"
                            ? "text-red-600 dark:text-red-400"
                            : n.severity === "warn"
                              ? "text-amber-600 dark:text-amber-400"
                              : "text-[var(--accent)]"
                        }`}
                      >
                        {n.kind}
                      </span>
                      <span className="text-[11px] text-[var(--text-muted)]">{formatShortTime(n.created_at)}</span>
                    </div>
                    <div className="font-semibold text-[var(--text-primary)]">{n.title}</div>
                  </div>
                  {!n.read && (
                    <button
                      type="button"
                      onClick={() => onMarkRead(n.notification_id)}
                      className="p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      title="Mark as read"
                    >
                      <Check className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
                <p className="text-[var(--text-secondary)] leading-relaxed break-words">{n.detail}</p>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
