/**
 * Exact IPC contract with the Rust backend (src-tauri/src/commands/).
 * Property names mirror the serde output of the Rust DTOs one-to-one.
 */

export interface UserSessionInfo {
  user_id: number;
  username: string;
  public_key_pem: string;
  public_key_fingerprint: string;
}

export interface EncryptedFileDto {
  id: number;
  user_id: number;
  original_name: string;
  encrypted_path: string;
  algorithm: string;
  file_size: number;
  created_at: string;
}

export interface PaginatedFilesDto {
  files: EncryptedFileDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface AppError {
  code: string;
  message: string;
}

export type CryptoAlgorithm = "AES" | "RSA" | "BLOWFISH" | "HYBRID";
