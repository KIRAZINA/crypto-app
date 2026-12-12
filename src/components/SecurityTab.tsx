import { useState } from "react";
import type { FormEvent } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { writeTextFile } from "@tauri-apps/plugin-fs";
import {
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  Loader2,
  Save,
  ShieldCheck,
} from "lucide-react";

import { changePassword, exportVault } from "../api/tauriClient";
import type { AppError, UserSessionInfo } from "../types/ipc";
import { PasswordChecklist, isPasswordValid } from "./shared";
import { useToast } from "./Toast";

const inputCls =
  "w-full rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500";

function Card({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-neutral-800 bg-neutral-900/70 p-5">
      <h3 className="text-sm font-semibold text-neutral-100">{title}</h3>
      <p className="mt-1 mb-4 text-xs text-neutral-500">{description}</p>
      {children}
    </section>
  );
}

export default function SecurityTab({ session }: { session: UserSessionInfo }) {
  const toast = useToast();

  // Vault export state
  const [accountPassword, setAccountPassword] = useState("");
  const [vaultPassword, setVaultPassword] = useState("");
  const [vaultConfirm, setVaultConfirm] = useState("");
  const [vaultBusy, setVaultBusy] = useState(false);

  // Password rotation state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newConfirm, setNewConfirm] = useState("");
  const [rotateBusy, setRotateBusy] = useState(false);

  async function copyText(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(`${what} copied to clipboard.`);
    } catch {
      toast.error("Clipboard access was denied by the OS.");
    }
  }

  async function savePemFile() {
    let destination: string | null = null;
    try {
      destination = await save({
        defaultPath: `${session.username}-public-key.pem`,
        filters: [{ name: "PEM public key", extensions: ["pem"] }],
      });
    } catch {
      toast.error("Could not open the save dialog.");
      return;
    }
    if (destination === null) {
      return;
    }
    try {
      await writeTextFile(destination, session.public_key_pem);
      toast.success(`Public key saved to ${destination}`);
    } catch {
      // Outside the fs scope (e.g. removable drive): clipboard fallback.
      await copyText(session.public_key_pem, "Public key PEM");
      toast.warning(
        `Automatic save to ${destination} was blocked; the PEM was copied to your clipboard instead.`,
      );
    }
  }

  async function handleExportVault(event: FormEvent) {
    event.preventDefault();
    if (!isPasswordValid(vaultPassword)) {
      toast.warning("Vault backup password must be at least 8 characters with a letter and a digit.");
      return;
    }
    if (vaultPassword !== vaultConfirm) {
      toast.warning("Vault backup passwords do not match.");
      return;
    }
    let destination: string | null = null;
    try {
      destination = await save({
        defaultPath: `${session.username}.vault`,
        filters: [{ name: "Crypto Vault", extensions: ["vault"] }],
      });
    } catch {
      toast.error("Could not open the save dialog.");
      return;
    }
    if (destination === null) {
      return;
    }
    setVaultBusy(true);
    try {
      await exportVault(accountPassword, vaultPassword, destination);
      toast.success(`Encrypted vault backup written to ${destination}`);
    } catch (e) {
      toast.error((e as AppError).message);
    } finally {
      setAccountPassword("");
      setVaultPassword("");
      setVaultConfirm("");
      setVaultBusy(false);
    }
  }

  async function handleRotate(event: FormEvent) {
    event.preventDefault();
    if (!isPasswordValid(newPassword)) {
      toast.warning("New password must be at least 8 characters with a letter and a digit.");
      return;
    }
    if (newPassword !== newConfirm) {
      toast.warning("New passwords do not match.");
      return;
    }
    setRotateBusy(true);
    try {
      await changePassword(currentPassword, newPassword);
      toast.success("Master password rotated. Your keys were re-wrapped at 600,000 PBKDF2 iterations.");
    } catch (e) {
      toast.error((e as AppError).message);
    } finally {
      setCurrentPassword("");
      setNewPassword("");
      setNewConfirm("");
      setRotateBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-semibold">Identity, Keys &amp; Security</h2>
        <p className="text-sm text-neutral-400">
          Your public identity is safe to share. Private keys never leave the Rust backend.
        </p>
      </div>

      <Card
        title="Public Key Identity"
        description="Share this PEM so others can encrypt hybrid messages and files exclusively for you."
      >
        <div className="mb-3 flex items-start gap-2 rounded-lg border border-neutral-800 bg-neutral-950/70 px-3 py-2">
          <Fingerprint className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden />
          <div className="min-w-0">
            <p className="text-[11px] font-medium tracking-wide text-neutral-500 uppercase">
              SHA-256 fingerprint
            </p>
            <p className="font-mono text-xs break-all text-emerald-200">
              {session.public_key_fingerprint}
            </p>
          </div>
        </div>
        <pre className="max-h-44 overflow-auto rounded-lg border border-neutral-800 bg-neutral-950/70 px-3 py-2 font-mono text-[11px] leading-relaxed text-neutral-300">
          {session.public_key_pem}
        </pre>
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => void copyText(session.public_key_pem, "Public key PEM")}
            className="flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs text-neutral-200 hover:border-emerald-500"
          >
            <Copy className="h-3.5 w-3.5" aria-hidden />
            Copy PEM
          </button>
          <button
            type="button"
            onClick={() => void savePemFile()}
            className="flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs text-neutral-200 hover:border-emerald-500"
          >
            <Download className="h-3.5 w-3.5" aria-hidden />
            Save .pem File
          </button>
        </div>
      </Card>

      <Card
        title="Encrypted Vault Backup"
        description="Exports all five of your keys (AES, RSA pair, Blowfish, file) wrapped under a separate vault password (PBKDF2 · 600,000 iterations). Restore it from the sign-in screen on any installation."
      >
        <form onSubmit={handleExportVault} className="space-y-3">
          <div>
            <label htmlFor="vault-account-pw" className="mb-1 block text-xs font-medium text-neutral-400">
              Current account password
            </label>
            <input
              id="vault-account-pw"
              type="password"
              className={inputCls}
              value={accountPassword}
              onChange={(e) => setAccountPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="vault-new-pw" className="mb-1 block text-xs font-medium text-neutral-400">
                New vault backup password
              </label>
              <input
                id="vault-new-pw"
                type="password"
                className={inputCls}
                value={vaultPassword}
                onChange={(e) => setVaultPassword(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>
            <div>
              <label htmlFor="vault-confirm-pw" className="mb-1 block text-xs font-medium text-neutral-400">
                Confirm vault password
              </label>
              <input
                id="vault-confirm-pw"
                type="password"
                className={inputCls}
                value={vaultConfirm}
                onChange={(e) => setVaultConfirm(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>
          </div>
          <PasswordChecklist password={vaultPassword} />
          <button
            type="submit"
            disabled={vaultBusy}
            className="flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {vaultBusy ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
            ) : (
              <Save className="h-4 w-4" aria-hidden />
            )}
            Export Encrypted Vault…
          </button>
        </form>
      </Card>

      <Card
        title="Rotate Master Password"
        description="Re-derives the master key at 600,000 PBKDF2 iterations with a fresh salt and re-wraps every key in one transaction. Encrypted files stay readable — only the wrapping changes."
      >
        <form onSubmit={handleRotate} className="space-y-3">
          <div>
            <label htmlFor="rotate-current" className="mb-1 block text-xs font-medium text-neutral-400">
              Current password
            </label>
            <input
              id="rotate-current"
              type="password"
              className={inputCls}
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="rotate-new" className="mb-1 block text-xs font-medium text-neutral-400">
                New password
              </label>
              <input
                id="rotate-new"
                type="password"
                className={inputCls}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>
            <div>
              <label htmlFor="rotate-confirm" className="mb-1 block text-xs font-medium text-neutral-400">
                Confirm new password
              </label>
              <input
                id="rotate-confirm"
                type="password"
                className={inputCls}
                value={newConfirm}
                onChange={(e) => setNewConfirm(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>
          </div>
          <PasswordChecklist password={newPassword} />
          <button
            type="submit"
            disabled={rotateBusy}
            className="flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {rotateBusy ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
            ) : (
              <KeyRound className="h-4 w-4" aria-hidden />
            )}
            {rotateBusy ? "Rotating (600k PBKDF2)…" : "Rotate Master Password"}
          </button>
          <p className="flex items-center gap-1.5 text-xs text-neutral-500">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
            Rotation happens entirely in Rust; the UI never sees your keys.
          </p>
        </form>
      </Card>
    </div>
  );
}
