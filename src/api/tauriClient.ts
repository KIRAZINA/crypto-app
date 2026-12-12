import { Channel, invoke } from "@tauri-apps/api/core";

import type {
  AppError,
  CryptoAlgorithm,
  EncryptedFileDto,
  PaginatedFilesDto,
  UserSessionInfo,
} from "../types/ipc";

/**
 * Normalizes anything Tauri rejects with into a readable AppError.
 * Rust commands reject with `{ code, message }`; anything else (JS
 * TypeErrors, plugin errors, strings) is wrapped as INTERNAL.
 */
export function normalizeError(error: unknown): AppError {
  if (error !== null && typeof error === "object") {
    const e = error as { code?: unknown; message?: unknown };
    if (typeof e.code === "string" && typeof e.message === "string") {
      return { code: e.code, message: e.message };
    }
    if (error instanceof Error) {
      return { code: "INTERNAL", message: error.message };
    }
  }
  if (typeof error === "string" && error.length > 0) {
    return { code: "INTERNAL", message: error };
  }
  return { code: "INTERNAL", message: "An unexpected error occurred." };
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    throw normalizeError(error);
  }
}

// ---------------------------------------------------------------------------
// Auth & session
// ---------------------------------------------------------------------------

export function registerUser(username: string, password: string): Promise<UserSessionInfo> {
  return call<UserSessionInfo>("register_user", { username, password });
}

export function loginUser(username: string, password: string): Promise<UserSessionInfo> {
  return call<UserSessionInfo>("login_user", { username, password });
}

export function logoutUser(): Promise<void> {
  return call<void>("logout_user");
}

export function getSessionStatus(): Promise<UserSessionInfo | null> {
  return call<UserSessionInfo | null>("get_session_status");
}

export function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  return call<void>("change_password", { currentPassword, newPassword });
}

// ---------------------------------------------------------------------------
// Text & hybrid crypto
// ---------------------------------------------------------------------------

export function encryptText(
  algorithm: CryptoAlgorithm,
  plaintext: string,
  recipientPem?: string,
): Promise<string> {
  return call<string>("encrypt_text", { algorithm, plaintext, recipientPem });
}

export function decryptText(algorithm: CryptoAlgorithm, ciphertext: string): Promise<string> {
  return call<string>("decrypt_text", { algorithm, ciphertext });
}

export function inspectRecipientPem(pem: string): Promise<string> {
  return call<string>("inspect_recipient_pem", { pem });
}

// ---------------------------------------------------------------------------
// File crypto & history
// ---------------------------------------------------------------------------

export function encryptFile(
  inputPath: string,
  outputDir: string,
  recipientPem: string | undefined,
  onProgress: Channel<number>,
): Promise<EncryptedFileDto> {
  return call<EncryptedFileDto>("encrypt_file", {
    inputPath,
    outputDir,
    recipientPem,
    onProgress,
  });
}

export function decryptFile(
  inputPath: string,
  outputDir: string,
  isHybrid: boolean,
  onProgress: Channel<number>,
): Promise<string> {
  return call<string>("decrypt_file", { inputPath, outputDir, isHybrid, onProgress });
}

export function getFileHistory(limit: number, offset: number): Promise<PaginatedFilesDto> {
  return call<PaginatedFilesDto>("get_file_history", { limit, offset });
}

export function deleteFileRecord(fileId: number): Promise<void> {
  return call<void>("delete_file_record", { fileId });
}

// ---------------------------------------------------------------------------
// Vault portability
// ---------------------------------------------------------------------------

export function exportVault(
  accountPassword: string,
  vaultPassword: string,
  destinationPath: string,
): Promise<void> {
  return call<void>("export_vault", { accountPassword, vaultPassword, destinationPath });
}

export function importVault(
  vaultPath: string,
  vaultPassword: string,
  targetUsername: string | undefined,
  newAccountPassword: string,
): Promise<UserSessionInfo> {
  return call<UserSessionInfo>("import_vault", {
    vaultPath,
    vaultPassword,
    targetUsername,
    newAccountPassword,
  });
}
