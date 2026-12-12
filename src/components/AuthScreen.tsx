import { useState } from "react";
import type { FormEvent } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { KeyRound, Loader2, Lock, LogIn, UserPlus } from "lucide-react";

import { importVault, loginUser, registerUser } from "../api/tauriClient";
import type { AppError, UserSessionInfo } from "../types/ipc";
import { PasswordChecklist, isPasswordValid } from "./shared";
import { useToast } from "./Toast";

type AuthTab = "signin" | "register" | "restore";

const inputCls =
  "w-full rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500";

function ErrorBanner({ error }: { error: AppError | null }) {
  if (error === null) {
    return null;
  }
  const locked = error.code === "ACCOUNT_LOCKED";
  return (
    <div
      role="alert"
      className={`rounded-lg border px-3 py-2 text-sm ${
        locked
          ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
          : "border-red-500/40 bg-red-500/10 text-red-200"
      }`}
    >
      {error.message}
    </div>
  );
}

export default function AuthScreen({
  onAuthenticated,
}: {
  onAuthenticated: (info: UserSessionInfo) => void;
}) {
  const [tab, setTab] = useState<AuthTab>("signin");
  const toast = useToast();

  // Sign-in state
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [signInError, setSignInError] = useState<AppError | null>(null);
  const [signInBusy, setSignInBusy] = useState(false);

  // Register state
  const [regUsername, setRegUsername] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirm, setRegConfirm] = useState("");
  const [regError, setRegError] = useState<AppError | null>(null);
  const [regBusy, setRegBusy] = useState(false);

  // Restore state
  const [vaultPath, setVaultPath] = useState("");
  const [vaultPassword, setVaultPassword] = useState("");
  const [targetUsername, setTargetUsername] = useState("");
  const [newAccountPassword, setNewAccountPassword] = useState("");
  const [newAccountConfirm, setNewAccountConfirm] = useState("");
  const [restoreError, setRestoreError] = useState<AppError | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);

  async function handleSignIn(event: FormEvent) {
    event.preventDefault();
    setSignInError(null);
    setSignInBusy(true);
    try {
      const info = await loginUser(username, password);
      onAuthenticated(info);
    } catch (e) {
      setSignInError(e as AppError);
    } finally {
      setPassword("");
      setSignInBusy(false);
    }
  }

  async function handleRegister(event: FormEvent) {
    event.preventDefault();
    setRegError(null);
    if (!isPasswordValid(regPassword)) {
      setRegError({
        code: "VALIDATION",
        message: "Password must be at least 8 characters and contain a letter and a digit.",
      });
      return;
    }
    if (regPassword !== regConfirm) {
      setRegError({ code: "VALIDATION", message: "Passwords do not match." });
      return;
    }
    setRegBusy(true);
    try {
      const info = await registerUser(regUsername, regPassword);
      toast.success(`Account created for ${info.username}.`);
      onAuthenticated(info);
    } catch (e) {
      setRegError(e as AppError);
    } finally {
      setRegPassword("");
      setRegConfirm("");
      setRegBusy(false);
    }
  }

  async function pickVaultFile() {
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "Crypto Vault", extensions: ["vault"] }],
      });
      if (typeof selected === "string") {
        setVaultPath(selected);
      }
    } catch {
      toast.error("Could not open the file picker.");
    }
  }

  async function handleRestore(event: FormEvent) {
    event.preventDefault();
    setRestoreError(null);
    if (!vaultPath) {
      setRestoreError({ code: "VALIDATION", message: "Select a .vault backup file first." });
      return;
    }
    if (!isPasswordValid(newAccountPassword)) {
      setRestoreError({
        code: "VALIDATION",
        message: "New account password must be at least 8 characters with a letter and a digit.",
      });
      return;
    }
    if (newAccountPassword !== newAccountConfirm) {
      setRestoreError({ code: "VALIDATION", message: "Passwords do not match." });
      return;
    }
    setRestoreBusy(true);
    try {
      const info = await importVault(
        vaultPath,
        vaultPassword,
        targetUsername.trim() || undefined,
        newAccountPassword,
      );
      toast.success(`Vault restored as ${info.username}.`);
      onAuthenticated(info);
    } catch (e) {
      setRestoreError(e as AppError);
    } finally {
      setVaultPassword("");
      setNewAccountPassword("");
      setNewAccountConfirm("");
      setRestoreBusy(false);
    }
  }

  const tabs: Array<{ id: AuthTab; label: string; icon: typeof Lock }> = [
    { id: "signin", label: "Sign In", icon: LogIn },
    { id: "register", label: "Create Account", icon: UserPlus },
    { id: "restore", label: "Restore Vault", icon: KeyRound },
  ];

  return (
    <div className="flex min-h-screen items-center justify-center bg-neutral-950 px-4 py-10 text-neutral-100">
      <div className="w-full max-w-md">
        <div className="mb-6 flex flex-col items-center gap-2 text-center">
          <div className="rounded-2xl bg-emerald-500/10 p-3">
            <Lock className="h-8 w-8 text-emerald-400" aria-hidden />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight">Crypto App</h1>
          <p className="text-sm text-neutral-400">
            End-to-end encrypted workspace. Keys never leave this device.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Authentication"
          className="mb-4 grid grid-cols-3 gap-1 rounded-xl border border-neutral-800 bg-neutral-900 p-1"
        >
          {tabs.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              role="tab"
              aria-selected={tab === id}
              type="button"
              onClick={() => setTab(id)}
              className={`flex items-center justify-center gap-1.5 rounded-lg px-2 py-2 text-xs font-medium transition-colors sm:text-sm ${
                tab === id
                  ? "bg-neutral-800 text-emerald-300 shadow"
                  : "text-neutral-400 hover:text-neutral-200"
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden />
              {label}
            </button>
          ))}
        </div>

        <div className="rounded-2xl border border-neutral-800 bg-neutral-900/70 p-6 shadow-xl">
          {tab === "signin" && (
            <form onSubmit={handleSignIn} className="space-y-4">
              <ErrorBanner error={signInError} />
              <div>
                <label htmlFor="signin-username" className="mb-1 block text-xs font-medium text-neutral-400">
                  Username
                </label>
                <input
                  id="signin-username"
                  className={inputCls}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>
              <div>
                <label htmlFor="signin-password" className="mb-1 block text-xs font-medium text-neutral-400">
                  Password
                </label>
                <input
                  id="signin-password"
                  type="password"
                  className={inputCls}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={signInBusy}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {signInBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <LogIn className="h-4 w-4" aria-hidden />}
                Sign In
              </button>
              <p className="text-center text-xs text-neutral-500">
                5 failed attempts lock the account for 60 seconds.
              </p>
            </form>
          )}

          {tab === "register" && (
            <form onSubmit={handleRegister} className="space-y-4">
              <ErrorBanner error={regError} />
              <div>
                <label htmlFor="reg-username" className="mb-1 block text-xs font-medium text-neutral-400">
                  Username
                </label>
                <input
                  id="reg-username"
                  className={inputCls}
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>
              <div>
                <label htmlFor="reg-password" className="mb-1 block text-xs font-medium text-neutral-400">
                  Password
                </label>
                <input
                  id="reg-password"
                  type="password"
                  className={inputCls}
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  autoComplete="new-password"
                  required
                />
                <div className="mt-2">
                  <PasswordChecklist password={regPassword} />
                </div>
              </div>
              <div>
                <label htmlFor="reg-confirm" className="mb-1 block text-xs font-medium text-neutral-400">
                  Confirm password
                </label>
                <input
                  id="reg-confirm"
                  type="password"
                  className={inputCls}
                  value={regConfirm}
                  onChange={(e) => setRegConfirm(e.target.value)}
                  autoComplete="new-password"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={regBusy}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {regBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <UserPlus className="h-4 w-4" aria-hidden />}
                Create Account
              </button>
            </form>
          )}

          {tab === "restore" && (
            <form onSubmit={handleRestore} className="space-y-4">
              <ErrorBanner error={restoreError} />
              <div>
                <span className="mb-1 block text-xs font-medium text-neutral-400">Vault backup file</span>
                <div className="flex gap-2">
                  <input
                    className={inputCls}
                    value={vaultPath}
                    placeholder="No file selected"
                    readOnly
                    aria-label="Vault file path"
                  />
                  <button
                    type="button"
                    onClick={pickVaultFile}
                    className="shrink-0 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-200 hover:border-emerald-500"
                  >
                    Browse…
                  </button>
                </div>
              </div>
              <div>
                <label htmlFor="restore-vault-password" className="mb-1 block text-xs font-medium text-neutral-400">
                  Vault password
                </label>
                <input
                  id="restore-vault-password"
                  type="password"
                  className={inputCls}
                  value={vaultPassword}
                  onChange={(e) => setVaultPassword(e.target.value)}
                  autoComplete="off"
                  required
                />
              </div>
              <div>
                <label htmlFor="restore-target" className="mb-1 block text-xs font-medium text-neutral-400">
                  Target username <span className="text-neutral-500">(optional — defaults to vault username)</span>
                </label>
                <input
                  id="restore-target"
                  className={inputCls}
                  value={targetUsername}
                  onChange={(e) => setTargetUsername(e.target.value)}
                  autoComplete="username"
                />
              </div>
              <div>
                <label htmlFor="restore-new-password" className="mb-1 block text-xs font-medium text-neutral-400">
                  New local account password
                </label>
                <input
                  id="restore-new-password"
                  type="password"
                  className={inputCls}
                  value={newAccountPassword}
                  onChange={(e) => setNewAccountPassword(e.target.value)}
                  autoComplete="new-password"
                  required
                />
                <div className="mt-2">
                  <PasswordChecklist password={newAccountPassword} />
                </div>
              </div>
              <div>
                <label htmlFor="restore-confirm" className="mb-1 block text-xs font-medium text-neutral-400">
                  Confirm new password
                </label>
                <input
                  id="restore-confirm"
                  type="password"
                  className={inputCls}
                  value={newAccountConfirm}
                  onChange={(e) => setNewAccountConfirm(e.target.value)}
                  autoComplete="new-password"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={restoreBusy}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {restoreBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <KeyRound className="h-4 w-4" aria-hidden />}
                Restore &amp; Sign In
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
