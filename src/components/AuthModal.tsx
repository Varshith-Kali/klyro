import React, { useState } from "react";
import { X, Lock } from "lucide-react";
import { api, setAuthToken, type AuthState } from "../api/client";
import { BrandWordmark } from "./BrandMark";

export function AuthModal({
  open,
  auth,
  onClose,
  onAuthenticated,
}: {
  open: boolean;
  auth: AuthState | null;
  onClose: () => void;
  onAuthenticated: () => void;
}) {
  const isClaim = !auth?.admin_configured;
  const [username, setUsername] = useState("secops-admin");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const resp = isClaim
        ? await api.claimAdmin(username, password)
        : await api.login(username, password);
      setAuthToken(resp.token);
      setPassword("");
      onAuthenticated();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/35 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Operator authentication"
    >
      <div className="w-full max-w-md surface-card p-6 space-y-5 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 space-y-2.5">
            <BrandWordmark />
            <div className="flex items-center gap-2 text-xs font-medium text-[var(--accent)]">
              <Lock className="w-3.5 h-3.5" />
              <span>{isClaim ? "First-Run Workspace Setup" : "Operator Sign In"}</span>
            </div>
            <h3 className="text-lg font-semibold text-[var(--text-primary)]">
              {isClaim ? "Create Admin Credential" : "Authenticate for Write Access"}
            </h3>
            <p className="text-xs text-[var(--text-muted)] leading-relaxed">
              {isClaim
                ? "Credentials are hashed locally with scrypt and session tokens remain in memory only."
                : "Admin or Analyst role is required to launch scans, run benchmarks, edit policies, or sign red-team scopes."}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-[var(--text-muted)] hover:bg-[var(--bg-subtle)]"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="operator-username" className="block text-xs font-medium text-[var(--text-secondary)]">Operator Username</label>
            <input
              id="operator-username"
              type="text"
              required
              minLength={3}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="operator-passphrase" className="block text-xs font-medium text-[var(--text-secondary)]">
              Passphrase (minimum 8 characters)
            </label>
            <input
              id="operator-passphrase"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter strong passphrase"
              className="w-full px-3 py-2 text-sm rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
          </div>

          {error && (
            <div role="alert" className="text-xs text-red-600 dark:text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium rounded-lg text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-50"
            >
              {submitting ? "Verifying..." : isClaim ? "Create Admin & Continue" : "Sign In"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
