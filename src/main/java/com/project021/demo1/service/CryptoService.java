package com.project021.demo1.service;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class CryptoService {

    private static final Logger logger = LoggerFactory.getLogger(CryptoService.class);

    private static final int SALT_LENGTH = 16;
    // Iteration count is now stored per-user in the database.
    // ITERATIONS is the default for new registrations; existing users keep
    // whatever count was used when they registered.
    public static final int ITERATIONS = com.project021.demo1.utils.SecurityDefaults.PBKDF2_ITERATIONS;
    private static final int KEY_LENGTH = 256;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int BLOWFISH_IV_LENGTH = 8;
    private static final int RSA_MAX_PLAINTEXT_BYTES = 190; // RSA-2048 with OAEP-SHA256
    private static final int HMAC_KEY_LENGTH = 256;
    private static final int HMAC_LENGTH = 32; // SHA-256 HMAC

    public static final String PEM_BEGIN = "-----BEGIN PUBLIC KEY-----";
    public static final String PEM_END = "-----END PUBLIC KEY-----";
    private static final int PEM_LINE_LENGTH = 64;
    private static final int MIN_RSA_BITS = 2048;

    public static final String HYBRID_TEXT_PREFIX = "CRYP-HYBRID-V1:";
    private static final byte[] HYBRID_TEXT_AAD = "CRYP-HYBRID-TEXT-V1".getBytes(StandardCharsets.UTF_8);
    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private final SecureRandom secureRandom = new SecureRandom();

    public String generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public SecretKey deriveMasterKey(String password, String saltStr) {
        return deriveMasterKey(password, saltStr, ITERATIONS);
    }

    public SecretKey deriveMasterKey(String password, String saltStr, int iterations) {
        char[] passwordChars = password == null ? null : password.toCharArray();
        try {
            return deriveMasterKey(passwordChars, saltStr, iterations);
        } finally {
            if (passwordChars != null) {
                Arrays.fill(passwordChars, '\0');
            }
        }
    }

    public SecretKey deriveMasterKey(char[] password, String saltStr) {
        return deriveMasterKey(password, saltStr, ITERATIONS);
    }

    public SecretKey deriveMasterKey(char[] password, String saltStr, int iterations) {
        if (password == null) {
            throw new IllegalArgumentException("Password cannot be null");
        }

        PBEKeySpec spec = null;
        try {
            byte[] salt = Base64.getDecoder().decode(saltStr);
            spec = new PBEKeySpec(password, salt, iterations, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } catch (Exception e) {
            throw new RuntimeException("Error deriving key", e);
        } finally {
            if (spec != null) {
                spec.clearPassword();
            }
        }
    }

    public String encryptWithMasterKey(byte[] data, SecretKey masterKey) {
        return encryptWithMasterKey(data, masterKey, null);
    }

    public String encryptWithMasterKey(byte[] data, SecretKey masterKey, byte[] aad) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);
            
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, spec);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            
            byte[] cipherText = cipher.doFinal(data);
            
            byte[] output = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, output, 0, iv.length);
            System.arraycopy(cipherText, 0, output, iv.length, cipherText.length);
            
            return Base64.getEncoder().encodeToString(output);
        } catch (Exception e) {
            throw new RuntimeException("Error encrypting with master key", e);
        }
    }

    public byte[] decryptWithMasterKey(String encryptedData, SecretKey masterKey) throws AEADBadTagException {
        return decryptWithMasterKey(encryptedData, masterKey, null);
    }

    public byte[] decryptWithMasterKey(String encryptedData, SecretKey masterKey, byte[] aad)
            throws AEADBadTagException {
        try {
            byte[] decoded = Base64.getDecoder().decode(encryptedData);
            
            byte[] iv = new byte[GCM_IV_LENGTH];
            System.arraycopy(decoded, 0, iv, 0, iv.length);
            
            byte[] cipherText = new byte[decoded.length - iv.length];
            System.arraycopy(decoded, iv.length, cipherText, 0, cipherText.length);
            
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, spec);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            
            return cipher.doFinal(cipherText);
        } catch (AEADBadTagException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Error decrypting with master key", e);
        }
    }

    public SecretKey generateRandomKey(String algorithm, int keySize) {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance(algorithm);
            keyGen.init(keySize);
            return keyGen.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("Error generating random key for " + algorithm, e);
        }
    }

    public SecretKey generateAESKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }

    public KeyPair generateRSAKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    public SecretKey generateBlowfishKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("Blowfish");
        keyGen.init(128);
        return keyGen.generateKey();
    }

    public String encryptAES(String input, SecretKey key) throws Exception {
        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        byte[] cipherText = cipher.doFinal(input.getBytes(StandardCharsets.UTF_8));
        
        byte[] output = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, output, 0, iv.length);
        System.arraycopy(cipherText, 0, output, iv.length, cipherText.length);
        return Base64.getEncoder().encodeToString(output);
    }
    
    public String decryptAES(String input, SecretKey key) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(input);
        byte[] iv = new byte[GCM_IV_LENGTH];
        System.arraycopy(decoded, 0, iv, 0, iv.length);
        byte[] cipherText = new byte[decoded.length - iv.length];
        System.arraycopy(decoded, iv.length, cipherText, 0, cipherText.length);
        
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        return new String(cipher.doFinal(cipherText), StandardCharsets.UTF_8);
    }

    public String encryptBlowfish(String input, SecretKey key) throws Exception {
        // Derive encryption subkey so the same raw key is not used for both
        // Blowfish/CBC encryption and HMAC-SHA256.
        byte[] encSubKeyBytes = deriveSubKey(key, "encryption");
        SecretKeySpec cipherKey = new SecretKeySpec(encSubKeyBytes, "Blowfish");

        byte[] iv = new byte[BLOWFISH_IV_LENGTH];
        secureRandom.nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, cipherKey, ivSpec);
        byte[] cipherText = cipher.doFinal(input.getBytes(StandardCharsets.UTF_8));

        // Generate HMAC for integrity check (Encrypt-then-MAC)
        byte[] ivAndCipher = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, ivAndCipher, 0, iv.length);
        System.arraycopy(cipherText, 0, ivAndCipher, iv.length, cipherText.length);
        byte[] hmac = computeHMAC(ivAndCipher, key);

        byte[] output = new byte[iv.length + cipherText.length + hmac.length];
        System.arraycopy(iv, 0, output, 0, iv.length);
        System.arraycopy(cipherText, 0, output, iv.length, cipherText.length);
        System.arraycopy(hmac, 0, output, iv.length + cipherText.length, hmac.length);
        return Base64.getEncoder().encodeToString(output);
    }

    public String decryptBlowfish(String input, SecretKey key) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(input);
        int cipherTextLength = decoded.length - BLOWFISH_IV_LENGTH - HMAC_LENGTH;
        
        if (cipherTextLength <= 0) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }

        byte[] iv = new byte[BLOWFISH_IV_LENGTH];
        byte[] cipherText = new byte[cipherTextLength];
        byte[] receivedHmac = new byte[HMAC_LENGTH];

        System.arraycopy(decoded, 0, iv, 0, iv.length);
        System.arraycopy(decoded, iv.length, cipherText, 0, cipherText.length);
        System.arraycopy(decoded, iv.length + cipherText.length, receivedHmac, 0, receivedHmac.length);

        // Verify HMAC before decryption (uses authentication subkey internally)
        byte[] ivAndCipher = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, ivAndCipher, 0, iv.length);
        System.arraycopy(cipherText, 0, ivAndCipher, iv.length, cipherText.length);
        byte[] computedHmac = computeHMAC(ivAndCipher, key);

        if (!MessageDigest.isEqual(receivedHmac, computedHmac)) {
            throw new SecurityException("Data integrity check failed. The data may have been tampered with.");
        }

        // Derive encryption subkey for decryption
        byte[] encSubKeyBytes = deriveSubKey(key, "encryption");
        SecretKeySpec cipherKey = new SecretKeySpec(encSubKeyBytes, "Blowfish");

        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, cipherKey, ivSpec);
        return new String(cipher.doFinal(cipherText), StandardCharsets.UTF_8);
    }

    private byte[] deriveSubKey(SecretKey sourceKey, String context) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        SecretKeySpec hmacKey = new SecretKeySpec(sourceKey.getEncoded(), "HmacSHA256");
        mac.init(hmacKey);
        return mac.doFinal(context.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] computeHMAC(byte[] data, SecretKey blowfishKey) throws Exception {
        // Derive authentication subkey so the same raw key is not used for
        // both Blowfish/CBC encryption and HMAC-SHA256.
        byte[] authSubKeyBytes = deriveSubKey(blowfishKey, "authentication");
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        SecretKeySpec hmacKey = new SecretKeySpec(authSubKeyBytes, "HmacSHA256");
        mac.init(hmacKey);
        return mac.doFinal(data);
    }
    
    public String encryptRSA(String input, java.security.PublicKey key) throws Exception {
        byte[] inputBytes = input.getBytes(StandardCharsets.UTF_8);
        if (inputBytes.length > RSA_MAX_PLAINTEXT_BYTES) {
            throw new IllegalArgumentException(
                "Input too large for RSA encryption. Maximum " + RSA_MAX_PLAINTEXT_BYTES +
                " bytes allowed, but input is " + inputBytes.length + " bytes. " +
                "Use AES or Blowfish for larger data."
            );
        }
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] cipherText = cipher.doFinal(inputBytes);
        return Base64.getEncoder().encodeToString(cipherText);
    }

    public String decryptRSA(String input, java.security.PrivateKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        byte[] decoded = Base64.getDecoder().decode(input);
        return new String(cipher.doFinal(decoded), StandardCharsets.UTF_8);
    }

    public String exportPublicKeyToPem(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "Public key cannot be null");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Public key has no encoded form");
        }
        String base64 = Base64.getEncoder().encodeToString(encoded);
        StringBuilder pem = new StringBuilder(base64.length() + 64);
        pem.append(PEM_BEGIN).append('\n');
        for (int offset = 0; offset < base64.length(); offset += PEM_LINE_LENGTH) {
            pem.append(base64, offset, Math.min(offset + PEM_LINE_LENGTH, base64.length())).append('\n');
        }
        pem.append(PEM_END).append('\n');
        return pem.toString();
    }

    public PublicKey importPublicKeyFromPem(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException("PEM public key cannot be null or empty");
        }
        String trimmed = pem.trim();
        if (!trimmed.startsWith(PEM_BEGIN) || !trimmed.endsWith(PEM_END)) {
            throw new IllegalArgumentException(
                    "Invalid PEM: expected '-----BEGIN PUBLIC KEY-----' / '-----END PUBLIC KEY-----' framing");
        }
        String body = trimmed.substring(PEM_BEGIN.length(), trimmed.length() - PEM_END.length())
                .replaceAll("\\s", "");
        if (body.isEmpty()) {
            throw new IllegalArgumentException("Invalid PEM: empty key material");
        }
        byte[] encoded;
        try {
            encoded = Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid PEM: Base64 decoding failed", e);
        }
        PublicKey publicKey;
        try {
            publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        } catch (InvalidKeySpecException e) {
            throw new IllegalArgumentException("Invalid PEM: not an X.509 RSA public key", e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid PEM: unable to parse RSA public key", e);
        }
        if (!(publicKey instanceof RSAPublicKey rsaPublicKey)) {
            throw new IllegalArgumentException("PEM does not contain an RSA public key");
        }
        int bits = rsaPublicKey.getModulus().bitLength();
        if (bits < MIN_RSA_BITS) {
            throw new IllegalArgumentException(
                    "RSA public key is too weak: " + bits + " bits (minimum " + MIN_RSA_BITS + " required)");
        }
        return publicKey;
    }

    public String computePublicKeyFingerprint(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "Public key cannot be null");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Public key has no encoded form");
        }
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(encoded);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 is not available", e);
        }
        StringBuilder fingerprint = new StringBuilder(digest.length * 3 - 1);
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                fingerprint.append(':');
            }
            fingerprint.append(String.format("%02X", digest[i] & 0xFF));
        }
        return fingerprint.toString();
    }

    public String encryptHybridText(String plaintext, PublicKey recipientPublicKey) throws Exception {
        Objects.requireNonNull(plaintext, "Plaintext cannot be null");
        Objects.requireNonNull(recipientPublicKey, "Recipient public key cannot be null");

        SecretKey ephemeralKey = generateAESKey();
        byte[] ephemeralBytes = ephemeralKey.getEncoded();
        try {
            Cipher wrapCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            wrapCipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey);
            byte[] wrappedKey = wrapCipher.doFinal(ephemeralBytes);

            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, ephemeralKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            cipher.updateAAD(HYBRID_TEXT_AAD);
            byte[] cipherText = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            Base64.Encoder encoder = Base64.getEncoder();
            return HYBRID_TEXT_PREFIX
                    + encoder.encodeToString(wrappedKey) + ":"
                    + encoder.encodeToString(iv) + ":"
                    + encoder.encodeToString(cipherText);
        } finally {
            if (ephemeralBytes != null) {
                Arrays.fill(ephemeralBytes, (byte) 0);
            }
            clearKey(ephemeralKey);
        }
    }

    public String decryptHybridText(String envelope, PrivateKey recipientPrivateKey) throws Exception {
        Objects.requireNonNull(recipientPrivateKey, "Recipient private key cannot be null");
        if (envelope == null || !envelope.startsWith(HYBRID_TEXT_PREFIX)) {
            throw new IllegalArgumentException("Invalid hybrid envelope: missing 'CRYP-HYBRID-V1:' prefix");
        }
        String[] parts = envelope.substring(HYBRID_TEXT_PREFIX.length()).split(":", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new IllegalArgumentException(
                    "Invalid hybrid envelope: expected wrappedKey:iv:ciphertext fields");
        }
        byte[] wrappedKey = decodeBase64Field(parts[0], "wrapped key");
        byte[] iv = decodeBase64Field(parts[1], "IV");
        byte[] cipherText = decodeBase64Field(parts[2], "ciphertext");
        if (iv.length != GCM_IV_LENGTH) {
            throw new IllegalArgumentException("Invalid hybrid envelope: IV must be 12 bytes");
        }

        byte[] ephemeralBytes;
        try {
            Cipher unwrapCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            unwrapCipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey);
            ephemeralBytes = unwrapCipher.doFinal(wrappedKey);
        } catch (Exception e) {
            throw new SecurityException("Unable to unwrap hybrid session key (wrong private key or tampered envelope)", e);
        }

        SecretKey ephemeralKey = null;
        try {
            ephemeralKey = new SecretKeySpec(ephemeralBytes, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, ephemeralKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            cipher.updateAAD(HYBRID_TEXT_AAD);
            byte[] plaintext = cipher.doFinal(cipherText);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (AEADBadTagException e) {
            throw new SecurityException("Hybrid envelope authentication failed (tampered data)", e);
        } finally {
            if (ephemeralBytes != null) {
                Arrays.fill(ephemeralBytes, (byte) 0);
            }
            if (ephemeralKey != null) {
                clearKey(ephemeralKey);
            }
        }
    }

    private static byte[] decodeBase64Field(String field, String name) {
        try {
            return Base64.getDecoder().decode(field);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid hybrid envelope: Base64 decoding failed for " + name, e);
        }
    }

    /**
     * Securely clears a {@link SecretKey} from memory.
     *
     * <p>Keys implementing {@link Destroyable} are destroyed first. Some JDK
     * providers (including {@code SecretKeySpec} on current JDKs) only inherit
     * the default throwing {@code destroy()} implementation, so we fall back
     * to clearing the internal {@code key} byte array reflectively. Reflective
     * access may be blocked by JPMS encapsulation; in that case the failure is
     * logged at debug level and never propagated.</p>
     */
    public void clearKey(SecretKey key) {
        clearKeyMaterial(key);
    }

    /**
     * Static backing implementation of {@link #clearKey(SecretKey)} so services
     * that do not hold a {@code CryptoService} reference (e.g. ephemeral-key
     * wiping in {@code FileEncryptionService}) share identical semantics.
     */
    public static void clearKeyMaterial(SecretKey key) {
        if (key == null) {
            return;
        }

        boolean destroyed = destroyQuietly(key, "secret key");
        if (!destroyed && key instanceof SecretKeySpec) {
            zeroSecretKeySpec((SecretKeySpec) key);
        }
    }

    /**
     * Best-effort destruction of a {@link KeyPair}'s private key material.
     *
     * <p>{@link KeyPair} exposes final fields, so callers must also drop their
     * own reference after invoking this method (see
     * {@code MainController#handleLogout}). JDK RSA private keys inherit the
     * default throwing {@code Destroyable#destroy()}; reflection fallback is
     * attempted but is normally blocked by JPMS encapsulation, so it is treated
     * as a non-fatal best-effort step.</p>
     */
    public void clearKeyPair(KeyPair keyPair) {
        if (keyPair == null) {
            return;
        }

        PrivateKey privateKey = keyPair.getPrivate();
        if (privateKey != null) {
            boolean destroyed = destroyQuietly(privateKey, "private key");
            if (!destroyed) {
                zeroKeyMaterialByReflection(privateKey);
            }
        }

        // KeyPair fields are final; explicitly drop local references so the
        // caller can null its own reference immediately after this call.
        privateKey = null;
    }

    /**
     * Destroys a {@link Destroyable} without letting expected failures (for
     * example, JDK RSA keys that reject destruction) escape to callers.
     *
     * @return {@code true} when the target reports itself destroyed
     */
    private static boolean destroyQuietly(Destroyable target, String description) {
        try {
            if (!target.isDestroyed()) {
                target.destroy();
            }
            return target.isDestroyed();
        } catch (DestroyFailedException e) {
            // Expected for keys that do not support destruction (e.g. JDK RSA).
            logger.debug("{} does not support secure destruction: {}", description, e.getMessage());
        } catch (RuntimeException e) {
            logger.warn("Unexpected error while destroying {}: {}", description, e.getMessage());
        }
        return false;
    }

    /**
     * Zeroes the internal byte array of a {@link SecretKeySpec}.
     */
    private static void zeroSecretKeySpec(SecretKeySpec key) {
        try {
            Field field = SecretKeySpec.class.getDeclaredField("key");
            field.setAccessible(true);
            byte[] keyBytes = (byte[]) field.get(key);
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        } catch (ReflectiveOperationException | RuntimeException e) {
            // InaccessibleObjectException (JPMS) extends RuntimeException. This
            // is an expected fallback failure when destroy() was not available.
            logger.debug("Unable to reflectively clear SecretKeySpec bytes: {}", e.getMessage());
        }
    }

    /**
     * Reflectively zeros byte/char key material fields. This is a best-effort
     * fallback for private keys that cannot be destroyed. BigInteger-based key
     * material (such as JDK RSA keys) is immutable and is intentionally not
     * touched; JPMS encapsulation usually prevents access anyway.
     */
    private void zeroKeyMaterialByReflection(PrivateKey privateKey) {
        for (Class<?> clazz = privateKey.getClass(); clazz != null && clazz != Object.class; clazz = clazz.getSuperclass()) {
            for (Field field : clazz.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                Class<?> type = field.getType();
                if (type != byte[].class && type != char[].class) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    Object value = field.get(privateKey);
                    if (value instanceof byte[] bytes) {
                        Arrays.fill(bytes, (byte) 0);
                    } else if (value instanceof char[] chars) {
                        Arrays.fill(chars, '\0');
                    }
                } catch (ReflectiveOperationException | RuntimeException e) {
                    logger.debug("Unable to reflectively clear private key material: {}", e.getMessage());
                    return;
                }
            }
        }
    }
}
