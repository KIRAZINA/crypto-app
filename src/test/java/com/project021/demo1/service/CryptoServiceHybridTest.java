package com.project021.demo1.service;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptoServiceHybridTest {

    private static CryptoService cryptoService;
    private static KeyPair recipientKeyPair;
    private static KeyPair otherKeyPair;

    @BeforeAll
    static void setUp() throws Exception {
        cryptoService = new CryptoService();
        recipientKeyPair = cryptoService.generateRSAKeyPair();
        otherKeyPair = cryptoService.generateRSAKeyPair();
    }

    @Test
    void pemExportImportRoundTripPreservesKey() throws Exception {
        String pem = cryptoService.exportPublicKeyToPem(recipientKeyPair.getPublic());

        assertTrue(pem.startsWith("-----BEGIN PUBLIC KEY-----\n"));
        assertTrue(pem.trim().endsWith("-----END PUBLIC KEY-----"));
        for (String line : pem.split("\n")) {
            assertTrue(line.length() <= 64, "PEM lines must be wrapped at 64 characters: " + line);
        }

        var imported = cryptoService.importPublicKeyFromPem(pem);
        assertArrayEquals(recipientKeyPair.getPublic().getEncoded(), imported.getEncoded());
        assertEquals(cryptoService.computePublicKeyFingerprint(recipientKeyPair.getPublic()),
                cryptoService.computePublicKeyFingerprint(imported));
    }

    @Test
    void pemImportToleratesWhitespaceAndCrlf() throws Exception {
        String pem = cryptoService.exportPublicKeyToPem(recipientKeyPair.getPublic())
                .replace("\n", "\r\n");
        String padded = "  \n" + pem + "\n\n";

        var imported = cryptoService.importPublicKeyFromPem(padded);
        assertArrayEquals(recipientKeyPair.getPublic().getEncoded(), imported.getEncoded());
    }

    @Test
    void fingerprintIsDeterministicSha256ColonHex() throws Exception {
        String fingerprint = cryptoService.computePublicKeyFingerprint(recipientKeyPair.getPublic());

        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(recipientKeyPair.getPublic().getEncoded());
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                expected.append(':');
            }
            expected.append(String.format("%02X", digest[i] & 0xFF));
        }

        assertEquals(expected.toString(), fingerprint);
        assertEquals(fingerprint, cryptoService.computePublicKeyFingerprint(recipientKeyPair.getPublic()));
        assertTrue(fingerprint.matches("([0-9A-F]{2}:){31}[0-9A-F]{2}"),
                "Fingerprint must be 32 colon-separated uppercase hex pairs");
    }

    @Test
    void fingerprintsDifferForDifferentKeys() {
        assertNotEquals(cryptoService.computePublicKeyFingerprint(recipientKeyPair.getPublic()),
                cryptoService.computePublicKeyFingerprint(otherKeyPair.getPublic()));
    }

    @Test
    void importRejectsMalformedPem() {
        String valid = cryptoService.exportPublicKeyToPem(recipientKeyPair.getPublic());
        String withoutFooter = valid.substring(0, valid.indexOf("-----END PUBLIC KEY-----"));
        String withoutHeader = valid.substring(valid.indexOf("-----BEGIN PUBLIC KEY-----")
                + "-----BEGIN PUBLIC KEY-----".length());
        String badBase64 = "-----BEGIN PUBLIC KEY-----\n!!!not-base64!!!\n-----END PUBLIC KEY-----\n";
        String emptyBody = "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n";
        String garbageBody = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";

        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(null));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(""));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem("   "));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem("not a pem"));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(withoutFooter));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(withoutHeader));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(badBase64));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(emptyBody));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(garbageBody));
        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(valid + "junk"));
    }

    @Test
    void importRejectsRsaKeysBelow2048Bits() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        String weakPem = cryptoService.exportPublicKeyToPem(generator.generateKeyPair().getPublic());

        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(weakPem));
    }

    @Test
    void importRejectsNonRsaKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        String ecPem = cryptoService.exportPublicKeyToPem(generator.generateKeyPair().getPublic());

        assertThrows(IllegalArgumentException.class, () -> cryptoService.importPublicKeyFromPem(ecPem));
    }

    @Test
    void pemHelpersRejectNullKeys() {
        assertThrows(NullPointerException.class, () -> cryptoService.exportPublicKeyToPem(null));
        assertThrows(NullPointerException.class, () -> cryptoService.computePublicKeyFingerprint(null));
    }

    @Test
    void importedKeyCanBeUsedForHybridEncryption() throws Exception {
        String pem = cryptoService.exportPublicKeyToPem(recipientKeyPair.getPublic());
        var imported = cryptoService.importPublicKeyFromPem(pem);
        assertTrue(((RSAPublicKey) imported).getModulus().bitLength() >= 2048);

        String envelope = cryptoService.encryptHybridText("for the recipient",
                imported);
        assertEquals("for the recipient",
                cryptoService.decryptHybridText(envelope, recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridTextRoundTripsLargeTextBeyondRsaLimit() throws Exception {
        String plaintext = "hybrid-".repeat(4096); // 28 KB, far beyond the 190-byte RSA limit
        assertTrue(plaintext.getBytes(StandardCharsets.UTF_8).length > 10 * 1024);

        String envelope = cryptoService.encryptHybridText(plaintext, recipientKeyPair.getPublic());

        assertTrue(envelope.startsWith("CRYP-HYBRID-V1:"));
        assertFalse(envelope.contains(plaintext));
        assertEquals(3, envelope.substring("CRYP-HYBRID-V1:".length()).split(":", -1).length);
        assertEquals(plaintext, cryptoService.decryptHybridText(envelope, recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridTextRoundTripsUnicodeAndEmptyText() throws Exception {
        String unicode = "héllo wörld — 你好 🔐";
        String envelope = cryptoService.encryptHybridText(unicode, recipientKeyPair.getPublic());
        assertEquals(unicode, cryptoService.decryptHybridText(envelope, recipientKeyPair.getPrivate()));

        String emptyEnvelope = cryptoService.encryptHybridText("", recipientKeyPair.getPublic());
        assertEquals("", cryptoService.decryptHybridText(emptyEnvelope, recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridEnvelopesUseFreshEphemeralKeys() throws Exception {
        String first = cryptoService.encryptHybridText("same plaintext", recipientKeyPair.getPublic());
        String second = cryptoService.encryptHybridText("same plaintext", recipientKeyPair.getPublic());
        assertNotEquals(first, second);
    }

    @Test
    void hybridTextWrongPrivateKeyIsRejected() throws Exception {
        String envelope = cryptoService.encryptHybridText("secret", recipientKeyPair.getPublic());

        assertThrows(SecurityException.class,
                () -> cryptoService.decryptHybridText(envelope, otherKeyPair.getPrivate()));
    }

    @Test
    void hybridTextTamperedCiphertextIsRejected() throws Exception {
        String envelope = cryptoService.encryptHybridText("tamper me gently", recipientKeyPair.getPublic());
        String tampered = flipFirstCharOfField(envelope, 2);

        assertThrows(SecurityException.class,
                () -> cryptoService.decryptHybridText(tampered, recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridTextTamperedWrappedKeyIsRejected() throws Exception {
        String envelope = cryptoService.encryptHybridText("tamper wrapped", recipientKeyPair.getPublic());
        String tampered = flipFirstCharOfField(envelope, 0);

        assertThrows(SecurityException.class,
                () -> cryptoService.decryptHybridText(tampered, recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridTextMalformedEnvelopesAreRejected() throws Exception {
        String valid = cryptoService.encryptHybridText("data", recipientKeyPair.getPublic());
        String[] parts = valid.substring("CRYP-HYBRID-V1:".length()).split(":", -1);
        String shortIv = parts[0] + ":" + Base64.getEncoder().encodeToString(new byte[5]) + ":" + parts[2];

        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText(null, recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText("", recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText("CRYP-HYBRID-V1:", recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText(parts[0] + ":" + parts[1], recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText(valid + ":extra", recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText("OTHER-V1:" + valid.substring(15),
                        recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText("CRYP-HYBRID-V1:!!!:" + parts[1] + ":" + parts[2],
                        recipientKeyPair.getPrivate()));
        assertThrows(IllegalArgumentException.class,
                () -> cryptoService.decryptHybridText("CRYP-HYBRID-V1:" + shortIv,
                        recipientKeyPair.getPrivate()));
    }

    @Test
    void hybridTextRejectsNullArguments() throws Exception {
        assertThrows(NullPointerException.class,
                () -> cryptoService.encryptHybridText(null, recipientKeyPair.getPublic()));
        assertThrows(NullPointerException.class,
                () -> cryptoService.encryptHybridText("x", null));
        assertThrows(NullPointerException.class,
                () -> cryptoService.decryptHybridText("CRYP-HYBRID-V1:a:b:c", null));
    }

    private static String flipFirstCharOfField(String envelope, int fieldIndex) {
        String prefix = "CRYP-HYBRID-V1:";
        String[] parts = envelope.substring(prefix.length()).split(":", -1);
        String field = parts[fieldIndex];
        char replacement = field.charAt(0) == 'A' ? 'B' : 'A';
        parts[fieldIndex] = replacement + field.substring(1);
        return prefix + String.join(":", parts);
    }
}
