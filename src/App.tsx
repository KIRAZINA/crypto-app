import { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

import { getSessionStatus, logoutUser } from "./api/tauriClient";
import AuthScreen from "./components/AuthScreen";
import { ToastProvider, useToast } from "./components/Toast";
import Workspace from "./components/Workspace";
import { useInactivityLock } from "./hooks/useInactivityLock";
import type { UserSessionInfo } from "./types/ipc";

const INACTIVITY_TIMEOUT_MS = 300_000; // 5 minutes

function Shell() {
  const toast = useToast();
  const [session, setSession] = useState<UserSessionInfo | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  useEffect(() => {
    let cancelled = false;
    getSessionStatus()
      .then((info) => {
        if (!cancelled) {
          setSession(info);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setSession(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setBootstrapping(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const lockSession = useCallback(async () => {
    try {
      await logoutUser();
    } catch {
      // Backend session may already be gone; local state still locks.
    }
    setSession(null);
    toast.warning("Session locked due to inactivity.");
  }, [toast]);

  const { remainingMs } = useInactivityLock(session !== null, INACTIVITY_TIMEOUT_MS, lockSession);

  if (bootstrapping) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-neutral-950 text-neutral-300">
        <p className="flex items-center gap-2 text-sm">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          Restoring session…
        </p>
      </div>
    );
  }

  if (session === null) {
    return <AuthScreen onAuthenticated={setSession} />;
  }

  return (
    <Workspace
      key={`${session.user_id}:${session.username}`}
      session={session}
      remainingMs={remainingMs}
      onSessionEnded={() => setSession(null)}
    />
  );
}

export default function App() {
  return (
    <ToastProvider>
      <Shell />
    </ToastProvider>
  );
}
