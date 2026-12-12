import { useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { readTextFile } from "@tauri-apps/plugin-fs";
import {
  ArrowLeftRight,
  CheckCircle2,
  Copy,
  FileUp,
  Loader2,
  Lock,
  LockOpen,
  ShieldAlert,
  XCircle,
} from "lucide-react";

import { decryptText, encryptText, inspectRecipientPem } from "../api/tauriClient";
import type { AppError, CryptoAlgorithm } from "../types/ipc";
import { useToast } from "./Toast";

const ALGORITHMS: Array<{ label: string; value: CryptoAlgorithm; hint: string }> = [
  { label: "AES-256-GCM", value: "AES", hint: "Your AES key" },
  { label: "Blowfish-EtM", value: "BLOWFISH", hint: "Your Blowfish key (encrypt-then-MAC)" },
  { label: "RSA-2048-OAEP", value: "RSA", hint: "max 190 bytes" },
  { label: "Hybrid (Recipient RSA)", value: "HYBRID", hint: "AES-GCM wrapped for a recipient" },
];

const RSA_MAX_BYTES = 190;
const textareaCls =
  "h-44 w-full resize-y rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-sm text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500";

type Mode = "encrypt" | "decrypt";

export default function TextCipherTab() {
  const toast = useToast();
  const [algorithm, setAlgorithm] = useState<CryptoAlgorithm>("AES");
  const [mode, setMode] = useState<Mode>("encrypt");
  const [input, setInput] = useState("");
  const [output, setOutput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<AppError | null>(null);

  const [pem, setPem] = useState("");
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [pemError, setPemError] = useState<string | null>(null);
  const [pemChecking, setPemChecking] = useState(false);
  const debounceRef = useRef<number | null>(null);

  const inputBytes = new TextEncoder().encode(input).length;
  const rsaTooLong = algorithm === "RSA" && mode === "encrypt" && inputBytes > RSA_MAX_BYTES;
  const showPemPanel = (algorithm === "HYBRID" || algorithm === "RSA") && mode === "encrypt";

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

  async function loadPemFile() {
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "Public key", extensions: ["pem", "txt"] }],
      });
      if (typeof selected === "string") {
        const text = await readTextFile(selected);
        setPem(text);
        setFingerprint(null);
        setPemError(null);
      }
    } catch (e) {
      toast.error(`Could not load PEM file: ${(e as Error)?.message ?? "unknown error"}`);
    }
  }

  async function runEncrypt() {
    setMode("encrypt");
    setError(null);
    if ((algorithm === "HYBRID" || algorithm === "RSA") && fingerprint === null) {
      setError({
        code: "VALIDATION",
        message: "Provide a valid recipient PEM (verified fingerprint required).",
      });
      return;
    }
    setBusy(true);
    try {
      const result = await encryptText(
        algorithm,
        input,
        algorithm === "HYBRID" || algorithm === "RSA" ? pem : undefined,
      );
      setOutput(result);
      toast.success("Encryption complete.");
    } catch (e) {
      const err = e as AppError;
      setError(err);
      toast.error(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function runDecrypt() {
    setMode("decrypt");
    setError(null);
    setBusy(true);
    try {
      const result = await decryptText(algorithm, input);
      setOutput(result);
      toast.success("Decryption complete.");
    } catch (e) {
      const err = e as AppError;
      setError(err);
      toast.error(err.message);
    } finally {
      setBusy(false);
    }
  }

  function swap() {
    setInput(output);
    setOutput("");
    setError(null);
  }

  async function copyOutput() {
    try {
      await navigator.clipboard.writeText(output);
      toast.success("Output copied to clipboard.");
    } catch {
      toast.error("Clipboard access was denied by the OS.");
    }
  }

  const encryptDisabled =
    busy ||
    rsaTooLong ||
    ((algorithm === "HYBRID" || algorithm === "RSA") && fingerprint === null);
  const active = ALGORITHMS.find((a) => a.value === algorithm);

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-semibold">Text &amp; Hybrid Cipher</h2>
        <p className="text-sm text-neutral-400">
          {active?.hint}. Keys stay in the Rust backend — only ciphertext crosses IPC.
        </p>
      </div>

      <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Algorithm">
        {ALGORITHMS.map((a) => (
          <button
            key={a.value}
            type="button"
            role="radio"
            aria-checked={algorithm === a.value}
            onClick={() => {
              setAlgorithm(a.value);
              setError(null);
            }}
            className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors ${
              algorithm === a.value
                ? "border-emerald-500 bg-emerald-500/15 text-emerald-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-neutral-500"
            }`}
          >
            {a.label}
          </button>
        ))}
      </div>

      {error !== null && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200"
        >
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
          {error.message}
        </div>
      )}

      {showPemPanel && (
        <div className="space-y-3 rounded-xl border border-neutral-800 bg-neutral-900/70 p-4">
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-sm font-medium text-neutral-200">Recipient Public Key (PEM)</h3>
            <button
              type="button"
              onClick={loadPemFile}
              className="flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-1.5 text-xs text-neutral-200 hover:border-emerald-500"
            >
              <FileUp className="h-3.5 w-3.5" aria-hidden />
              Load .pem file…
            </button>
          </div>
          <textarea
            className="h-32 w-full resize-y rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-xs text-neutral-100 placeholder-neutral-500 outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500"
            value={pem}
            onChange={(e) => setPem(e.target.value)}
            placeholder={"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}
            aria-label="Recipient public key PEM"
            spellCheck={false}
          />
          {pemChecking && (
            <p className="flex items-center gap-2 text-xs text-neutral-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Verifying key…
            </p>
          )}
          {fingerprint !== null && (
            <p className="flex flex-wrap items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden />
              <span className="font-medium">Verified recipient</span>
              <span className="font-mono break-all">{fingerprint}</span>
            </p>
          )}
          {pemError !== null && (
            <p className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
              <XCircle className="h-4 w-4 shrink-0" aria-hidden />
              {pemError}
            </p>
          )}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-1.5 flex items-baseline justify-between">
            <label htmlFor="cipher-input" className="text-xs font-medium text-neutral-400">
              Input
            </label>
            <span
              className={`text-xs ${rsaTooLong ? "font-semibold text-red-400" : "text-neutral-500"}`}
            >
              {inputBytes} bytes
              {algorithm === "RSA" ? ` / ${RSA_MAX_BYTES} max` : ""}
              {rsaTooLong ? " — exceeds RSA-OAEP limit" : ""}
            </span>
          </div>
          <textarea
            id="cipher-input"
            className={textareaCls}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={mode === "encrypt" ? "Plaintext…" : "Ciphertext (Base64 or CRYP-HYBRID-V1 envelope)…"}
            spellCheck={false}
          />
        </div>
        <div>
          <label htmlFor="cipher-output" className="mb-1.5 block text-xs font-medium text-neutral-400">
            Output
          </label>
          <textarea
            id="cipher-output"
            className={textareaCls}
            value={output}
            readOnly
            placeholder="Result appears here…"
            spellCheck={false}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={runEncrypt}
          disabled={encryptDisabled}
          className="flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy && mode === "encrypt" ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          ) : (
            <Lock className="h-4 w-4" aria-hidden />
          )}
          Encrypt
        </button>
        <button
          type="button"
          onClick={runDecrypt}
          disabled={busy}
          className="flex items-center gap-2 rounded-lg border border-neutral-700 bg-neutral-800 px-4 py-2 text-sm font-medium text-neutral-100 hover:border-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy && mode === "decrypt" ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          ) : (
            <LockOpen className="h-4 w-4" aria-hidden />
          )}
          Decrypt
        </button>
        <button
          type="button"
          onClick={swap}
          className="flex items-center gap-2 rounded-lg border border-neutral-700 bg-neutral-800 px-4 py-2 text-sm text-neutral-200 hover:border-neutral-500"
        >
          <ArrowLeftRight className="h-4 w-4" aria-hidden />
          Swap Input/Output
        </button>
        <button
          type="button"
          onClick={copyOutput}
          disabled={output === ""}
          className="flex items-center gap-2 rounded-lg border border-neutral-700 bg-neutral-800 px-4 py-2 text-sm text-neutral-200 hover:border-neutral-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Copy className="h-4 w-4" aria-hidden />
          Copy to Clipboard
        </button>
        {rsaTooLong && (
          <span className="text-xs text-red-400">
            Raw RSA is capped at {RSA_MAX_BYTES} bytes — use Hybrid for longer text.
          </span>
        )}
      </div>
    </div>
  );
}
