package com.project021.demo1.service;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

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
    private boolean destroyQuietly(Destroyable target, String description) {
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
    private void zeroSecretKeySpec(SecretKeySpec key) {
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
