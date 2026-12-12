import { useCallback, useEffect, useRef, useState } from "react";
import { Channel } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import { readTextFile } from "@tauri-apps/plugin-fs";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  FileLock2,
  FileUp,
  FolderOpen,
  Loader2,
  Lock,
  LockOpen,
  Trash2,
  XCircle,
} from "lucide-react";

import {
  decryptFile,
  deleteFileRecord,
  encryptFile,
  getFileHistory,
  inspectRecipientPem,
} from "../api/tauriClient";
import type { AppError, EncryptedFileDto } from "../types/ipc";
import { baseNameOfPath, dirOfPath, formatBytes } from "./shared";
import { useToast } from "./Toast";

const PAGE_SIZE = 20;
const textInputCls =
  "w-full rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500";

type FileMode = "encrypt" | "decrypt";

export default function FileCipherTab() {
  const toast = useToast();
  const [mode, setMode] = useState<FileMode>("encrypt");
  const [inputPath, setInputPath] = useState("");
  const [outputDir, setOutputDir] = useState("");
  const [hybrid, setHybrid] = useState(false);
  const [pem, setPem] = useState("");
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [pemError, setPemError] = useState<string | null>(null);
  const [pemChecking, setPemChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);

  const [files, setFiles] = useState<EncryptedFileDto[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [historyLoading, setHistoryLoading] = useState(false);
  const debounceRef = useRef<number | null>(null);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const showPemPanel = mode === "encrypt" && hybrid;

  const loadHistory = useCallback(async (targetPage: number) => {
    setHistoryLoading(true);
    try {
      const result = await getFileHistory(PAGE_SIZE, (targetPage - 1) * PAGE_SIZE);
      setFiles(result.files);
      setTotal(result.total);
      setPage(targetPage);
    } catch (e) {
      toast.error((e as AppError).message);
    } finally {
      setHistoryLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void loadHistory(1);
  }, [loadHistory]);

  // Native drag-and-drop: dropping a file anywhere on this tab selects it.
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    (async () => {
      try {
        const fn = await getCurrentWebview().onDragDropEvent((event) => {
          if (event.payload.type === "drop" && event.payload.paths.length > 0) {
            setInputPath(event.payload.paths[0]);
            toast.info("Dropped file selected.");
          }
        });
        if (cancelled) {
          fn();
        } else {
          unlisten = fn;
        }
      } catch {
        // Drag-drop unavailable outside the Tauri webview; pickers still work.
      }
    })();
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [toast]);

  useEffect(() => {
    if (!showPemPanel) {
      return;
    }
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    if (pem.trim() === "") {
      setFingerprint(null);
      setPemError(null);
      setPemChecking(false);
      return;
    }
    setPemChecking(true);
    debounceRef.current = window.setTimeout(() => {
      inspectRecipientPem(pem)
        .then((fp) => {
          setFingerprint(fp);
          setPemError(null);
        })
        .catch((e: AppError) => {
          setFingerprint(null);
          setPemError(e.message);
        })
        .finally(() => setPemChecking(false));
    }, 400);
    return () => {
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current);
      }
    };
  }, [pem, showPemPanel]);

  async function pickInput() {
    try {
      const selected = await open({ multiple: false });
      if (typeof selected === "string") {
        setInputPath(selected);
      }
    } catch {
      toast.error("Could not open the file picker.");
    }
  }

  async function pickOutputDir() {
    try {
      const selected = await open({ directory: true, multiple: false });
      if (typeof selected === "string") {
        setOutputDir(selected);
      }
    } catch {
      toast.error("Could not open the folder picker.");
    }
  }

  async function loadPemFile() {
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "Public key", extensions: ["pem", "txt"] }],
      });
      if (typeof selected === "string") {
        setPem(await readTextFile(selected));
        setFingerprint(null);
        setPemError(null);
      }
    } catch (e) {
      toast.error(`Could not load PEM file: ${(e as Error)?.message ?? "unknown error"}`);
    }
  }

  async function run() {
    if (!inputPath) {
      toast.warning("Select an input file first (or drop one onto this tab).");
      return;
    }
    if (mode === "encrypt" && hybrid && fingerprint === null) {
      toast.warning("Provide a verified recipient PEM for hybrid encryption.");
      return;
    }
    const effectiveOutputDir = outputDir || (mode === "decrypt" ? dirOfPath(inputPath) : "");
    if (!effectiveOutputDir) {
      toast.warning("Select an output directory first.");
      return;
    }
    const channel = new Channel<number>();
    channel.onmessage = (value) => {
      setProgress(Math.min(100, Math.max(0, Math.round(value * 100))));
    };
    setBusy(true);
    setProgress(0);
    try {
      if (mode === "encrypt") {
        const record = await encryptFile(
          inputPath,
          effectiveOutputDir,
          hybrid ? pem : undefined,
          channel,
        );
        toast.success(`Encrypted to ${record.encrypted_path}`);
        await loadHistory(1);
      } else {
        const outPath = await decryptFile(inputPath, effectiveOutputDir, hybrid, channel);
        toast.success(`Decrypted to ${outPath}`);
      }
    } catch (e) {
      toast.error((e as AppError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(record: EncryptedFileDto) {
    const confirmed = window.confirm(
      `Delete the history record for "${record.original_name}"?\nThe encrypted file on disk is not removed.`,
    );
    if (!confirmed) {
      return;
    }
    try {
      await deleteFileRecord(record.id);
      toast.success("History record deleted.");
      await loadHistory(page);
    } catch (e) {
      toast.error((e as AppError).message);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold">File Encryption &amp; History</h2>
        <p className="text-sm text-neutral-400">
          Chunked AES-256-GCM streaming in Rust worker threads. Drop a file anywhere here to select it.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="File mode">
        <button
          type="button"
          role="radio"
          aria-checked={mode === "encrypt"}
          onClick={() => setMode("encrypt")}
          className={`flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium ${
            mode === "encrypt"
              ? "border-emerald-500 bg-emerald-500/10 text-emerald-200"
              : "border-neutral-800 bg-neutral-900 text-neutral-400 hover:text-neutral-200"
          }`}
        >
          <FileLock2 className="h-4 w-4" aria-hidden />
          Encrypt File
        </button>
        <button
          type="button"
          role="radio"
          aria-checked={mode === "decrypt"}
          onClick={() => setMode("decrypt")}
          className={`flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium ${
            mode === "decrypt"
              ? "border-emerald-500 bg-emerald-500/10 text-emerald-200"
              : "border-neutral-800 bg-neutral-900 text-neutral-400 hover:text-neutral-200"
          }`}
        >
          <LockOpen className="h-4 w-4" aria-hidden />
          Decrypt File
        </button>
      </div>

      <div className="space-y-4 rounded-xl border border-neutral-800 bg-neutral-900/70 p-4">
        <div>
          <span className="mb-1 block text-xs font-medium text-neutral-400">
            {mode === "encrypt" ? "Input file" : "Encrypted file (.enc / .henc)"}
          </span>
          <div className="flex gap-2">
            <input
              className={textInputCls}
              value={inputPath}
              onChange={(e) => setInputPath(e.target.value)}
              placeholder="Select a file…"
              aria-label="Input file path"
            />
            <button
              type="button"
              onClick={pickInput}
              className="flex shrink-0 items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-200 hover:border-emerald-500"
            >
              <FileUp className="h-4 w-4" aria-hidden />
              Browse…
            </button>
          </div>
          {inputPath !== "" && (
            <p className="mt-1 truncate text-xs text-neutral-500">{baseNameOfPath(inputPath)}</p>
          )}
        </div>

        <div>
          <span className="mb-1 block text-xs font-medium text-neutral-400">
            Output directory{" "}
            <span className="text-neutral-500">
              {mode === "decrypt" ? "(defaults to the input folder)" : ""}
            </span>
          </span>
          <div className="flex gap-2">
            <input
              className={textInputCls}
              value={outputDir}
              onChange={(e) => setOutputDir(e.target.value)}
              placeholder="Select destination folder…"
              aria-label="Output directory"
            />
            <button
              type="button"
              onClick={pickOutputDir}
              className="flex shrink-0 items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-200 hover:border-emerald-500"
            >
              <FolderOpen className="h-4 w-4" aria-hidden />
              Browse…
            </button>
          </div>
        </div>

        <label className="flex cursor-pointer items-center gap-2.5 text-sm text-neutral-300">
          <input
            type="checkbox"
            checked={hybrid}
            onChange={(e) => setHybrid(e.target.checked)}
            className="h-4 w-4 rounded border-neutral-600 bg-neutral-800 accent-emerald-500"
          />
          {mode === "encrypt"
            ? "Hybrid recipient mode (.henc — wrap the file key for a recipient)"
            : "Hybrid file (.henc — decrypt with my private key)"}
        </label>

        {showPemPanel && (
          <div className="space-y-2 rounded-lg border border-neutral-800 bg-neutral-950/60 p-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-neutral-300">Recipient Public Key (PEM)</span>
              <button
                type="button"
                onClick={loadPemFile}
                className="rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-xs text-neutral-200 hover:border-emerald-500"
              >
                Load .pem…
              </button>
            </div>
            <textarea
              className="h-24 w-full resize-y rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-xs text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500"
              value={pem}
              onChange={(e) => setPem(e.target.value)}
              placeholder="-----BEGIN PUBLIC KEY-----…"
              aria-label="Recipient public key PEM"
              spellCheck={false}
            />
            {pemChecking && (
              <p className="flex items-center gap-2 text-xs text-neutral-400">
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Verifying key…
              </p>
            )}
            {fingerprint !== null && (
              <p className="flex flex-wrap items-center gap-2 text-xs text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden />
                <span className="break-all font-mono">{fingerprint}</span>
              </p>
            )}
            {pemError !== null && (
              <p className="flex items-center gap-2 text-xs text-red-300">
                <XCircle className="h-4 w-4 shrink-0" aria-hidden />
                {pemError}
              </p>
            )}
          </div>
        )}

        {(busy || progress > 0) && (
          <div>
            <div className="mb-1 flex justify-between text-xs text-neutral-400">
              <span>{mode === "encrypt" ? "Encrypting…" : "Decrypting…"}</span>
              <span>{progress}%</span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-neutral-800">
              <div
                className="h-full rounded-full bg-emerald-500 transition-[width] duration-150"
                style={{ width: `${progress}%` }}
                role="progressbar"
                aria-valuenow={progress}
                aria-valuemin={0}
                aria-valuemax={100}
              />
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={run}
          disabled={busy}
          className="flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {busy ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          ) : mode === "encrypt" ? (
            <Lock className="h-4 w-4" aria-hidden />
          ) : (
            <LockOpen className="h-4 w-4" aria-hidden />
          )}
          {mode === "encrypt" ? "Encrypt File" : "Decrypt File"}
        </button>
      </div>

      <div className="rounded-xl border border-neutral-800 bg-neutral-900/70">
        <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-3">
          <h3 className="text-sm font-semibold">Encrypted Files History</h3>
          <span className="text-xs text-neutral-500">
            {total} record{total === 1 ? "" : "s"}
          </span>
        </div>
        {historyLoading ? (
          <p className="flex items-center gap-2 px-4 py-8 text-sm text-neutral-400">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading history…
          </p>
        ) : files.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-neutral-500">
            No encrypted files yet. Encrypt a file to see it listed here.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-sm">
              <thead className="text-xs tracking-wide text-neutral-500 uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Original file</th>
                  <th className="px-4 py-2.5 font-medium">Algorithm</th>
                  <th className="px-4 py-2.5 font-medium">Size</th>
                  <th className="px-4 py-2.5 font-medium">Created</th>
                  <th className="px-4 py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {files.map((record) => (
                  <tr key={record.id} className="border-t border-neutral-800/70 hover:bg-neutral-800/40">
                    <td className="px-4 py-2.5">
                      <span className="font-medium text-neutral-100">{record.original_name}</span>
                      <span className="block max-w-56 truncate text-xs text-neutral-500" title={record.encrypted_path}>
                        {record.encrypted_path}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                          record.algorithm.includes("HYBRID")
                            ? "border-violet-500/40 bg-violet-500/10 text-violet-300"
                            : "border-sky-500/40 bg-sky-500/10 text-sky-300"
                        }`}
                      >
                        {record.algorithm}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-neutral-300">
                      {formatBytes(record.file_size)}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-neutral-400">{record.created_at}</td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDelete(record)}
                        aria-label={`Delete record for ${record.original_name}`}
                        className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-xs text-red-300 hover:border-red-500"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden />
                        Delete Record
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-neutral-800 px-4 py-3 text-sm">
          <span className="text-neutral-400">
            Page {page} of {totalPages}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 1 || historyLoading}
              onClick={() => void loadHistory(page - 1)}
              className="flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 hover:border-neutral-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden />
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages || historyLoading}
              onClick={() => void loadHistory(page + 1)}
              className="flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 hover:border-neutral-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" aria-hidden />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
