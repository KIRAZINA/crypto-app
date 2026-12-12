package com.project021.demo1.utils;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Canonical Additional Authenticated Data (AAD) contexts for keys wrapped by
 * the master key.
 *
 * <p>Binding a wrapped key to both its owner and its purpose prevents a
 * ciphertext from being moved to another user's row or swapped between key
 * columns (for example, using a wrapped file key where an AES key is
 * expected).</p>
 */
public final class KeyWrapContext {

    public static final String AES_KEY = "AES_KEY";
    public static final String RSA_PUBLIC_KEY = "RSA_PUBLIC_KEY";
    public static final String RSA_PRIVATE_KEY = "RSA_PRIVATE_KEY";
    public static final String BLOWFISH_KEY = "BLOWFISH_KEY";
    public static final String FILE_KEY = "FILE_KEY";

    private KeyWrapContext() {
    }

    public static byte[] forPurpose(String username, String purpose) {
        Objects.requireNonNull(username, "Username cannot be null");
        Objects.requireNonNull(purpose, "Purpose cannot be null");
        return (username + ":" + purpose).getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] aesKey(String username) {
        return forPurpose(username, AES_KEY);
    }

    public static byte[] rsaPublicKey(String username) {
        return forPurpose(username, RSA_PUBLIC_KEY);
    }

    public static byte[] rsaPrivateKey(String username) {
        return forPurpose(username, RSA_PRIVATE_KEY);
    }

    public static byte[] blowfishKey(String username) {
        return forPurpose(username, BLOWFISH_KEY);
    }

    public static byte[] fileKey(String username) {
        return forPurpose(username, FILE_KEY);
    }
}
