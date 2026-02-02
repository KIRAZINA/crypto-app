package com.project021.demo1.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class CryptoServiceTest {

    private CryptoService cryptoService;

    @BeforeEach
    void setUp() {
        cryptoService = new CryptoService();
    }

    @Test
    void testGenerateSalt() {
        String salt = cryptoService.generateSalt();
        assertNotNull(salt);
        assertFalse(salt.isEmpty());
        // Should be Base64 encoded
        assertDoesNotThrow(() -> Base64.getDecoder().decode(salt));
    }

    @Test
    void testDeriveMasterKey() {
        String password = "testPassword";
        String salt = cryptoService.generateSalt();
        
        SecretKey key1 = cryptoService.deriveMasterKey(password, salt);
        SecretKey key2 = cryptoService.deriveMasterKey(password, salt);
        
        assertNotNull(key1);
        assertEquals("AES", key1.getAlgorithm());
        assertArrayEquals(key1.getEncoded(), key2.getEncoded(), "Key derivation should be deterministic");
    }

    @Test
    void testEncryptionDecryptionRoundTrip() {
        String password = "testPassword";
        String salt = cryptoService.generateSalt();
        SecretKey masterKey = cryptoService.deriveMasterKey(password, salt);
        
        String originalData = "Secret Data 123";
        byte[] originalBytes = originalData.getBytes();
        
        String encrypted = cryptoService.encryptWithMasterKey(originalBytes, masterKey);
        assertNotNull(encrypted);
        assertNotEquals(originalData, encrypted);
        
        byte[] decryptedBytes = cryptoService.decryptWithMasterKey(encrypted, masterKey);
        String decryptedData = new String(decryptedBytes);
        
        assertEquals(originalData, decryptedData);
    }

    @Test
    void testGenerateRandomKey() {
        SecretKey aesKey = cryptoService.generateRandomKey("AES", 256);
        assertNotNull(aesKey);
        assertEquals("AES", aesKey.getAlgorithm());
        assertEquals(32, aesKey.getEncoded().length); // 256 bits = 32 bytes

        SecretKey blowfishKey = cryptoService.generateRandomKey("Blowfish", 128);
        assertNotNull(blowfishKey);
        assertEquals("Blowfish", blowfishKey.getAlgorithm());
        assertEquals(16, blowfishKey.getEncoded().length); // 128 bits = 16 bytes
    }

    @Test
    void testAESEncryptionDecryption() throws Exception {
        SecretKey key = cryptoService.generateAESKey();
        assertNotNull(key);
        assertEquals("AES", key.getAlgorithm());

        String original = "Hello AES World";
        String encrypted = cryptoService.encryptAES(original, key);
        assertNotNull(encrypted);
        assertNotEquals(original, encrypted);

        String decrypted = cryptoService.decryptAES(encrypted, key);
        assertEquals(original, decrypted);
    }

    @Test
    void testBlowfishEncryptionDecryption() throws Exception {
        SecretKey key = cryptoService.generateBlowfishKey();
        assertNotNull(key);
        assertEquals("Blowfish", key.getAlgorithm());

        String original = "Hello Blowfish World";
        String encrypted = cryptoService.encryptBlowfish(original, key);
        assertNotNull(encrypted);
        assertNotEquals(original, encrypted);

        String decrypted = cryptoService.decryptBlowfish(encrypted, key);
        assertEquals(original, decrypted);
    }

    @Test
    void testRSAEncryptionDecryption() throws Exception {
        KeyPair keyPair = cryptoService.generateRSAKeyPair();
        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("RSA", keyPair.getPublic().getAlgorithm());

        String original = "Hello RSA World";
        String encrypted = cryptoService.encryptRSA(original, keyPair.getPublic());
        assertNotNull(encrypted);
        assertNotEquals(original, encrypted);

        String decrypted = cryptoService.decryptRSA(encrypted, keyPair.getPrivate());
        assertEquals(original, decrypted);
    }
}
