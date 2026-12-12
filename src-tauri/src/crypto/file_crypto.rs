use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use rsa::{RsaPrivateKey, RsaPublicKey};
use zeroize::Zeroizing;

use super::asymmetric::{decrypt_rsa_bytes, encrypt_rsa_bytes};
use super::error::{CryptoError, CryptoResult};
use super::symmetric::{gcm_decrypt, gcm_encrypt, generate_aes_key, random_bytes, GCM_TAG_LENGTH};

pub const MAGIC: &[u8; 4] = b"CRYP";
pub const FORMAT_VERSION: u8 = 0x02;
pub const HEADER_SIZE: usize = 25;
pub const BASE_IV_LENGTH: usize = 16;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

pub const HYBRID_MAGIC: &[u8; 4] = b"CRYH";
pub const HYBRID_VERSION: u8 = 0x01;
pub const HYBRID_FIXED_HEADER_SIZE: usize = 7;
pub const MAX_WRAPPED_KEY_LENGTH: usize = 8192;

const LEGACY_IV_LENGTH: usize = 12;

fn triage_io(result: io::Result<()>, truncated_msg: &'static str) -> CryptoResult<()> {
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            Err(CryptoError::MalformedFormat(truncated_msg.to_string()))
        }
        Err(e) => Err(CryptoError::Io(e)),
    }
}

fn temp_output_path(output: &Path) -> PathBuf {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let name = output
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let mut rnd = [0u8; 8];
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    parent.join(format!("{name}.tmp-{}", hex::encode(rnd)))
}

fn move_into_place(temp: &Path, output: &Path) -> CryptoResult<()> {
    std::fs::rename(temp, output)?;
    Ok(())
}

fn cleanup_temp(result: CryptoResult<()>, temp: &Path) -> CryptoResult<()> {
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

fn derive_nonce(base_iv: &[u8], chunk_index: u64) -> CryptoResult<[u8; 12]> {
    if base_iv.len() != BASE_IV_LENGTH {
        return Err(CryptoError::InvalidIvLength {
            expected: BASE_IV_LENGTH,
            actual: base_iv.len(),
        });
    }
    if chunk_index > u32::MAX as u64 {
        return Err(CryptoError::InvalidArgument(
            "chunk index exceeds the 32-bit nonce counter space".to_string(),
        ));
    }
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&base_iv[..8]);
    nonce[8..].copy_from_slice(&(chunk_index as u32).to_be_bytes());
    Ok(nonce)
}

fn build_aad(header: &[u8], chunk_index: u64, last_chunk: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 8 + 1);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(if last_chunk { 0x01 } else { 0x00 });
    aad
}

fn build_header(chunk_size: u32, base_iv: &[u8]) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    header[..4].copy_from_slice(MAGIC);
    header[4] = FORMAT_VERSION;
    header[5..9].copy_from_slice(&chunk_size.to_be_bytes());
    header[9..].copy_from_slice(base_iv);
    header
}

fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> CryptoResult<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = reader.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn write_chunk<W: Write>(
    writer: &mut W,
    header: &[u8],
    base_iv: &[u8],
    chunk_index: u64,
    data: &[u8],
    last_chunk: bool,
    key: &[u8],
) -> CryptoResult<()> {
    let nonce = derive_nonce(base_iv, chunk_index)?;
    let aad = build_aad(header, chunk_index, last_chunk);
    let ct = gcm_encrypt(key, &nonce, data, &aad)?;
    writer.write_all(&(ct.len() as u32).to_be_bytes())?;
    writer.write_all(&ct)?;
    Ok(())
}

fn encrypt_v2_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8],
) -> CryptoResult<()> {
    let base_iv = random_bytes(BASE_IV_LENGTH);
    let header = build_header(DEFAULT_CHUNK_SIZE as u32, &base_iv);
    writer.write_all(&header)?;

    let mut current = vec![0u8; DEFAULT_CHUNK_SIZE];
    let current_len = read_chunk(reader, &mut current)?;
    if current_len == 0 {
        write_chunk(writer, &header, &base_iv, 0, &[], true, key)?;
        return Ok(());
    }

    let mut next = vec![0u8; DEFAULT_CHUNK_SIZE];
    let mut chunk_index: u64 = 0;
    let mut cur_len = current_len;
    loop {
        let next_len = read_chunk(reader, &mut next)?;
        let last = next_len == 0;
        write_chunk(
            writer,
            &header,
            &base_iv,
            chunk_index,
            &current[..cur_len],
            last,
            key,
        )?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        cur_len = next_len;
        chunk_index += 1;
    }
    Ok(())
}

fn read_chunk_length<R: Read>(reader: &mut R) -> CryptoResult<Option<usize>> {
    let mut first = [0u8; 1];
    let n = reader.read(&mut first)?;
    if n == 0 {
        return Ok(None);
    }
    let mut rest = [0u8; 3];
    triage_io(
        reader.read_exact(&mut rest),
        "trailing bytes after the final encrypted chunk",
    )?;
    let len = u32::from_be_bytes([first[0], rest[0], rest[1], rest[2]]);
    Ok(Some(len as usize))
}

fn validate_chunk_length(chunk_length: usize, chunk_size: usize) -> CryptoResult<()> {
    if chunk_length < GCM_TAG_LENGTH || chunk_length > chunk_size + GCM_TAG_LENGTH {
        return Err(CryptoError::MalformedFormat(format!(
            "invalid encrypted chunk length: {chunk_length}"
        )));
    }
    Ok(())
}

fn decrypt_v2_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8],
) -> CryptoResult<()> {
    let mut header = [0u8; HEADER_SIZE];
    triage_io(reader.read_exact(&mut header), "truncated v2 header")?;
    if &header[..4] != MAGIC {
        return Err(CryptoError::MalformedFormat(
            "invalid v2 magic bytes".to_string(),
        ));
    }
    if header[4] != FORMAT_VERSION {
        return Err(CryptoError::MalformedFormat(format!(
            "unsupported file format version: {}",
            header[4]
        )));
    }
    let chunk_size = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(CryptoError::MalformedFormat(format!(
            "invalid chunk size in v2 header: {chunk_size}"
        )));
    }
    let base_iv: [u8; BASE_IV_LENGTH] =
        header[9..]
            .try_into()
            .map_err(|_| CryptoError::InvalidIvLength {
                expected: BASE_IV_LENGTH,
                actual: header.len() - 9,
            })?;

    let mut current_length = read_chunk_length(reader)?
        .ok_or_else(|| CryptoError::MalformedFormat("v2 file contains no chunks".to_string()))?;
    validate_chunk_length(current_length, chunk_size)?;

    let mut chunk_index: u64 = 0;
    loop {
        let mut cipher_text = vec![0u8; current_length];
        triage_io(
            reader.read_exact(&mut cipher_text),
            "truncated chunk ciphertext",
        )?;
        let next_length = read_chunk_length(reader)?;
        let last_chunk = next_length.is_none();
        if let Some(nl) = next_length {
            validate_chunk_length(nl, chunk_size)?;
        }

        let nonce = derive_nonce(&base_iv, chunk_index)?;
        let aad = build_aad(&header, chunk_index, last_chunk);
        let plaintext = gcm_decrypt(key, &nonce, &cipher_text, &aad)?;
        writer.write_all(&plaintext)?;

        if last_chunk {
            break;
        }
        chunk_index += 1;
        current_length = next_length.unwrap_or(0);
    }
    Ok(())
}

fn peek_magic(path: &Path, expected: &[u8]) -> CryptoResult<bool> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; expected.len()];
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total == buf.len() && buf == expected)
}

fn decrypt_legacy(input: &Path, output: &Path, key: &[u8]) -> CryptoResult<()> {
    let data = std::fs::read(input)?;
    if data.len() < LEGACY_IV_LENGTH + GCM_TAG_LENGTH {
        return Err(CryptoError::MalformedCiphertext(
            "legacy encrypted file is too short".to_string(),
        ));
    }
    let (iv, ct) = data.split_at(LEGACY_IV_LENGTH);
    let plaintext = gcm_decrypt(key, iv, ct, &[])?;
    std::fs::write(output, plaintext)?;
    Ok(())
}

/// Encrypts a file in the v2 chunked format under a personal AES-256 key.
/// Output is written to a temporary file and atomically moved into place.
pub fn encrypt_file(input: &Path, output: &Path, key: &[u8]) -> CryptoResult<()> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key.len(),
        });
    }
    let temp = temp_output_path(output);
    let result = (|| -> CryptoResult<()> {
        let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, File::open(input)?);
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, File::create(&temp)?);
        encrypt_v2_stream(&mut reader, &mut writer, key)?;
        writer.flush()?;
        Ok(())
    })();
    cleanup_temp(result, &temp)?;
    move_into_place(&temp, output)
}

/// Decrypts a v2 file, falling back to the legacy v1 one-shot format when the
/// `CRYP` magic is absent. Output is atomically moved into place on success.
pub fn decrypt_file(input: &Path, output: &Path, key: &[u8]) -> CryptoResult<()> {
    if peek_magic(input, MAGIC)? {
        let temp = temp_output_path(output);
        let result = (|| -> CryptoResult<()> {
            let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, File::open(input)?);
            let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, File::create(&temp)?);
            decrypt_v2_stream(&mut reader, &mut writer, key)?;
            writer.flush()?;
            Ok(())
        })();
        cleanup_temp(result, &temp)?;
        move_into_place(&temp, output)
    } else {
        let temp = temp_output_path(output);
        let result = decrypt_legacy(input, &temp, key);
        cleanup_temp(result, &temp)?;
        move_into_place(&temp, output)
    }
}

/// Encrypts a file for an RSA recipient (`CRYH` hybrid format) using an
/// ephemeral AES-256 key wrapped with RSA-OAEP-SHA256.
pub fn encrypt_file_for_recipient(
    input: &Path,
    output: &Path,
    recipient_public_key: &RsaPublicKey,
) -> CryptoResult<()> {
    let ephemeral: Zeroizing<Vec<u8>> = generate_aes_key();
    let wrapped = encrypt_rsa_bytes(&ephemeral, recipient_public_key)?;
    if wrapped.len() > u16::MAX as usize {
        return Err(CryptoError::InvalidArgument(
            "wrapped ephemeral key exceeds the 2-byte length field".to_string(),
        ));
    }
    let temp = temp_output_path(output);
    let result = (|| -> CryptoResult<()> {
        let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, File::open(input)?);
        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, File::create(&temp)?);
        writer.write_all(HYBRID_MAGIC)?;
        writer.write_all(&[HYBRID_VERSION])?;
        writer.write_all(&(wrapped.len() as u16).to_be_bytes())?;
        writer.write_all(&wrapped)?;
        encrypt_v2_stream(&mut reader, &mut writer, &ephemeral)?;
        writer.flush()?;
        Ok(())
    })();
    cleanup_temp(result, &temp)?;
    move_into_place(&temp, output)
}

/// Decrypts a `CRYH` hybrid file with the recipient's private key.
pub fn decrypt_hybrid_file(
    input: &Path,
    output: &Path,
    recipient_private_key: &RsaPrivateKey,
) -> CryptoResult<()> {
    let temp = temp_output_path(output);
    let result = (|| -> CryptoResult<()> {
        let mut reader = BufReader::with_capacity(DEFAULT_CHUNK_SIZE, File::open(input)?);
        let mut fixed = [0u8; HYBRID_FIXED_HEADER_SIZE];
        triage_io(reader.read_exact(&mut fixed), "truncated hybrid header")?;
        if &fixed[..4] != HYBRID_MAGIC {
            return Err(CryptoError::MalformedFormat(
                "invalid hybrid magic bytes".to_string(),
            ));
        }
        if fixed[4] != HYBRID_VERSION {
            return Err(CryptoError::MalformedFormat(format!(
                "unsupported hybrid format version: {}",
                fixed[4]
            )));
        }
        let wrapped_len = u16::from_be_bytes([fixed[5], fixed[6]]) as usize;
        if wrapped_len == 0 || wrapped_len > MAX_WRAPPED_KEY_LENGTH {
            return Err(CryptoError::MalformedFormat(format!(
                "invalid wrapped key length: {wrapped_len}"
            )));
        }
        let mut wrapped = vec![0u8; wrapped_len];
        triage_io(reader.read_exact(&mut wrapped), "truncated hybrid header")?;
        let ephemeral = decrypt_rsa_bytes(&wrapped, recipient_private_key).map_err(|_| {
            CryptoError::MalformedFormat(
                "unable to unwrap hybrid session key (wrong private key or tampered envelope)"
                    .to_string(),
            )
        })?;

        let mut writer = BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, File::create(&temp)?);
        decrypt_v2_stream(&mut reader, &mut writer, &ephemeral)?;
        writer.flush()?;
        Ok(())
    })();
    cleanup_temp(result, &temp)?;
    move_into_place(&temp, output)
}

/// Decrypts a file with a recipient private key, auto-detecting the `CRYH`
/// magic. Personal `.enc` files must use `decrypt_file` with the AES key.
pub fn decrypt_file_with_private_key(
    input: &Path,
    output: &Path,
    recipient_private_key: &RsaPrivateKey,
) -> CryptoResult<()> {
    if peek_magic(input, HYBRID_MAGIC)? {
        decrypt_hybrid_file(input, output, recipient_private_key)
    } else {
        Err(CryptoError::MalformedFormat(
            "file is not a CRYP-HYBRID (.henc) file; use the SecretKey overload for personal .enc files"
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::asymmetric;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_path(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "crypto-app-tauri-test-{}-{label}-{n}",
            std::process::id()
        ))
    }

    fn round_trip(data: &[u8]) {
        let key = generate_aes_key();
        let plain = temp_path("plain");
        let enc = temp_path("enc");
        let dec = temp_path("dec");
        std::fs::write(&plain, data).expect("write plain");
        encrypt_file(&plain, &enc, &key).expect("encrypt_file");
        decrypt_file(&enc, &dec, &key).expect("decrypt_file");
        assert_eq!(std::fs::read(&dec).expect("read dec"), data);
        let _ = std::fs::remove_file(&plain);
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }

    #[test]
    fn empty_file_round_trip() {
        round_trip(b"");
    }

    #[test]
    fn small_file_round_trip() {
        round_trip(b"hello v2 world");
    }

    #[test]
    fn multi_chunk_round_trip() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        round_trip(&data);
    }

    #[test]
    fn tampered_chunk_fails_and_output_not_created() {
        let key = generate_aes_key();
        let plain = temp_path("plain");
        let enc = temp_path("enc");
        let dec = temp_path("dec");
        std::fs::write(&plain, b"tamper-evident payload").expect("write");
        encrypt_file(&plain, &enc, &key).expect("encrypt");
        let mut bytes = std::fs::read(&enc).expect("read enc");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&enc, &bytes).expect("rewrite");
        assert!(decrypt_file(&enc, &dec, &key).is_err());
        assert!(!dec.exists());
        let _ = std::fs::remove_file(&plain);
        let _ = std::fs::remove_file(&enc);
    }

    #[test]
    fn legacy_v1_decrypts() {
        let key = generate_aes_key();
        let iv = random_bytes(LEGACY_IV_LENGTH);
        let ct = gcm_encrypt(&key, &iv, b"legacy plaintext", &[]).expect("legacy encrypt");
        let enc = temp_path("legacy");
        let dec = temp_path("legacy-dec");
        let mut blob = iv.clone();
        blob.extend_from_slice(&ct);
        std::fs::write(&enc, &blob).expect("write legacy");
        decrypt_file(&enc, &dec, &key).expect("legacy decrypt");
        assert_eq!(std::fs::read(&dec).expect("read"), b"legacy plaintext");
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }

    #[test]
    fn hybrid_file_round_trip() {
        let (pub_der, priv_der) = asymmetric::generate_rsa_keypair().expect("keygen");
        let pub_key = asymmetric::import_public_key_der(&pub_der).expect("import pub");
        let priv_key = asymmetric::import_private_key_der(&priv_der).expect("import priv");
        let plain = temp_path("hybrid-plain");
        let enc = temp_path("hybrid-enc");
        let dec = temp_path("hybrid-dec");
        std::fs::write(&plain, b"for your eyes only").expect("write");
        encrypt_file_for_recipient(&plain, &enc, &pub_key).expect("hybrid encrypt");
        assert_eq!(&std::fs::read(&enc).expect("read")[..4], b"CRYH");
        decrypt_file_with_private_key(&enc, &dec, &priv_key).expect("hybrid decrypt");
        assert_eq!(
            std::fs::read(&dec).expect("read dec"),
            b"for your eyes only"
        );
        let _ = std::fs::remove_file(&plain);
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }
}
