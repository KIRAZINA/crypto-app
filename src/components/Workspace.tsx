import { useState } from "react";
import {
  FileLock2,
  Fingerprint,
  Loader2,
  Lock,
  ShieldCheck,
  Timer,
  Type,
} from "lucide-react";

import { logoutUser } from "../api/tauriClient";
import type { AppError, UserSessionInfo } from "../types/ipc";
import { formatRemaining } from "./shared";
import { useToast } from "./Toast";
import TextCipherTab from "./TextCipherTab";
import FileCipherTab from "./FileCipherTab";
import SecurityTab from "./SecurityTab";

type WorkspaceTab = "text" | "files" | "security";

const NAV_ITEMS: Array<{ id: WorkspaceTab; label: string; icon: typeof Type }> = [
  { id: "text", label: "Text & Hybrid Cipher", icon: Type },
  { id: "files", label: "File Encryption & History", icon: FileLock2 },
  { id: "security", label: "Identity, Keys & Security", icon: ShieldCheck },
];

export default function Workspace({
  session,
  remainingMs,
  onSessionEnded,
}: {
  session: UserSessionInfo;
  remainingMs: number | null;
  onSessionEnded: () => void;
}) {
  const toast = useToast();
  const [tab, setTab] = useState<WorkspaceTab>("text");
  const [loggingOut, setLoggingOut] = useState(false);

  async function handleLogout() {
    setLoggingOut(true);
    try {
      await logoutUser();
      toast.info("Session locked. All keys were zeroized in Rust memory.");
      onSessionEnded();
    } catch (e) {
      toast.error((e as AppError).message);
    } finally {
      setLoggingOut(false);
    }
  }

  const lockSoon = remainingMs !== null && remainingMs < 60_000;

  return (
    <div className="flex h-screen flex-col bg-neutral-950 text-neutral-100">
      <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-neutral-800 bg-neutral-900/80 px-4">
        <div className="flex items-center gap-2.5">
          <span className="rounded-lg bg-emerald-500/10 p-1.5">
            <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden />
          </span>
          <span className="font-semibold tracking-tight">Crypto App</span>
        </div>

        <div className="flex items-center gap-2 sm:gap-3">
          <span
            className="hidden max-w-56 items-center gap-1.5 truncate rounded-full border border-neutral-700 bg-neutral-800 px-3 py-1 font-mono text-[11px] text-neutral-300 lg:flex"
            title={`SHA-256 public key fingerprint\n${session.public_key_fingerprint}`}
          >
            <Fingerprint className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden />
            {session.public_key_fingerprint.slice(0, 23)}…
          </span>
          <span
            className={`flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium ${
              lockSoon
                ? "border-amber-500/50 bg-amber-500/10 text-amber-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-300"
            }`}
            title="Session auto-locks after 5 minutes of inactivity"
          >
            <Timer className="h-3.5 w-3.5" aria-hidden />
            {formatRemaining(remainingMs)}
          </span>
          <span className="flex items-center gap-2 rounded-full border border-neutral-700 bg-neutral-800 py-1 pr-3 pl-1">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-emerald-600 text-xs font-semibold text-white">
              {session.username.slice(0, 1).toUpperCase()}
            </span>
            <span className="max-w-28 truncate text-xs font-medium">{session.username}</span>
          </span>
          <button
            type="button"
            onClick={() => void handleLogout()}
            disabled={loggingOut}
            className="flex items-center gap-1.5 rounded-lg bg-neutral-800 px-3 py-1.5 text-xs font-medium text-neutral-100 ring-1 ring-neutral-700 hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loggingOut ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
            ) : (
              <Lock className="h-3.5 w-3.5" aria-hidden />
            )}
            Lock / Logout
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        <nav
          aria-label="Workspace"
          className="hidden w-60 shrink-0 flex-col gap-1 border-r border-neutral-800 bg-neutral-900/50 p-3 md:flex"
        >
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              aria-current={tab === id ? "page" : undefined}
              onClick={() => setTab(id)}
              className={`flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                tab === id
                  ? "bg-neutral-800 text-emerald-300"
                  : "text-neutral-400 hover:bg-neutral-800/60 hover:text-neutral-100"
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden />
              {label}
            </button>
          ))}
          <p className="mt-auto px-3 text-[11px] leading-relaxed text-neutral-600">
            Session auto-locks after 5 minutes without input. Keys are zeroized in Rust on lock.
          </p>
        </nav>

        <div className="flex min-w-0 flex-1 flex-col">
          <nav
            aria-label="Workspace tabs"
            className="flex gap-1 overflow-x-auto border-b border-neutral-800 bg-neutral-900/50 px-3 py-2 md:hidden"
          >
            {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                aria-current={tab === id ? "page" : undefined}
                onClick={() => setTab(id)}
                className={`flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  tab === id
                    ? "bg-neutral-800 text-emerald-300"
                    : "text-neutral-400 hover:text-neutral-100"
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden />
                {label.split(" & ")[0]}
              </button>
            ))}
          </nav>

          <main className="min-h-0 flex-1 overflow-y-auto">
            <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6">
              {tab === "text" && <TextCipherTab />}
              {tab === "files" && <FileCipherTab />}
              {tab === "security" && <SecurityTab session={session} />}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
