import { Check, X } from "lucide-react";

export interface PasswordChecks {
  length: boolean;
  letter: boolean;
  digit: boolean;
}

export function passwordChecks(password: string): PasswordChecks {
  return {
    length: password.length >= 8,
    letter: /[A-Za-z]/.test(password),
    digit: /\d/.test(password),
  };
}

export function isPasswordValid(password: string): boolean {
  const c = passwordChecks(password);
  return c.length && c.letter && c.digit;
}

export function PasswordChecklist({ password }: { password: string }) {
  const checks = passwordChecks(password);
  const rows: Array<[string, boolean]> = [
    ["At least 8 characters", checks.length],
    ["Contains a letter", checks.letter],
    ["Contains a digit", checks.digit],
  ];
  return (
    <ul className="space-y-1 text-xs">
      {rows.map(([label, ok]) => (
        <li
          key={label}
          className={`flex items-center gap-1.5 ${ok ? "text-emerald-400" : "text-neutral-500"}`}
        >
          {ok ? (
            <Check className="h-3.5 w-3.5" aria-hidden />
          ) : (
            <X className="h-3.5 w-3.5" aria-hidden />
          )}
          {label}
        </li>
      ))}
    </ul>
  );
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[unit]}`;
}

export function formatRemaining(ms: number | null): string {
  if (ms === null) {
    return "—";
  }
  const totalSeconds = Math.max(0, Math.ceil(ms / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${seconds.toString().padStart(2, "0")}`;
}

/** Directory portion of a Windows or POSIX path string. */
export function dirOfPath(path: string): string {
  const idx = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return idx >= 0 ? path.slice(0, idx) : path;
}

export function baseNameOfPath(path: string): string {
  const idx = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return idx >= 0 ? path.slice(idx + 1) : path;
}
