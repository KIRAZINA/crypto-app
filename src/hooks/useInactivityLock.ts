import { useEffect, useRef, useState } from "react";

const ACTIVITY_EVENTS = ["mousemove", "mousedown", "keydown", "touchstart", "scroll"] as const;

export interface InactivityLockState {
  /** Milliseconds until auto-lock (null while unauthenticated). */
  remainingMs: number | null;
}

/**
 * Locks the session after `timeoutMs` (default 5 minutes) without user
 * activity. Listens to mouse/keyboard/touch/scroll activity on `window`
 * only while authenticated; fires `onLock` exactly once per idle period.
 */
export function useInactivityLock(
  isAuthenticated: boolean,
  timeoutMs: number,
  onLock: () => Promise<void> | void,
): InactivityLockState {
  const [remainingMs, setRemainingMs] = useState<number | null>(null);
  const deadlineRef = useRef<number | null>(null);
  const firedRef = useRef(false);
  const onLockRef = useRef(onLock);
  onLockRef.current = onLock;

  useEffect(() => {
    if (!isAuthenticated) {
      deadlineRef.current = null;
      firedRef.current = false;
      setRemainingMs(null);
      return;
    }

    const reset = () => {
      deadlineRef.current = Date.now() + timeoutMs;
      firedRef.current = false;
      setRemainingMs(timeoutMs);
    };

    reset();

    const onActivity = () => {
      if (!firedRef.current) {
        reset();
      }
    };
    for (const event of ACTIVITY_EVENTS) {
      window.addEventListener(event, onActivity, { passive: true });
    }

    const ticker = window.setInterval(() => {
      const deadline = deadlineRef.current;
      if (deadline === null) {
        return;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        setRemainingMs(0);
        if (!firedRef.current) {
          firedRef.current = true;
          void onLockRef.current();
        }
      } else {
        setRemainingMs(remaining);
      }
    }, 500);

    return () => {
      for (const event of ACTIVITY_EVENTS) {
        window.removeEventListener(event, onActivity);
      }
      window.clearInterval(ticker);
    };
  }, [isAuthenticated, timeoutMs]);

  return { remainingMs };
}
