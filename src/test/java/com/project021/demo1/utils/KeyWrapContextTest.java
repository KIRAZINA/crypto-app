package com.project021.demo1.utils;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Test;

class KeyWrapContextTest {

    @Test
    void aadValuesBindUsernameAndPurposeInUtf8() {
        assertArrayEquals("alice:AES_KEY".getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.aesKey("alice"));
        assertArrayEquals("alice:RSA_PUBLIC_KEY".getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.rsaPublicKey("alice"));
        assertArrayEquals("alice:RSA_PRIVATE_KEY".getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.rsaPrivateKey("alice"));
        assertArrayEquals("alice:BLOWFISH_KEY".getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.blowfishKey("alice"));
        assertArrayEquals("alice:FILE_KEY".getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.fileKey("alice"));
    }

    @Test
    void nonAsciiUsernamesUseUtf8Encoding() {
        String username = "\u00fcser\u4e2d";
        assertArrayEquals((username + ":FILE_KEY").getBytes(StandardCharsets.UTF_8),
                KeyWrapContext.fileKey(username));
    }

    @Test
    void nullUsernameIsRejected() {
        assertThrows(NullPointerException.class, () -> KeyWrapContext.aesKey(null));
    }

    @Test
    void nullPurposeIsRejected() {
        assertThrows(NullPointerException.class, () -> KeyWrapContext.forPurpose("alice", null));
    }
}
