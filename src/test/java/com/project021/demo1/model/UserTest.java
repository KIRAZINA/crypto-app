package com.project021.demo1.model;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class UserTest {

    @Test
    void testValidUserCreation() {
        User user = new User(1, "testuser", "hash123", "salt123");
        assertEquals(1, user.getId());
        assertEquals("testuser", user.getUsername());
        assertEquals("hash123", user.getPasswordHash());
        assertEquals("salt123", user.getSalt());
    }

    @Test
    void testInvalidUsername() {
        assertThrows(IllegalArgumentException.class, () -> new User(1, null, "hash", "salt"));
        assertThrows(IllegalArgumentException.class, () -> new User(1, "", "hash", "salt"));
        assertThrows(IllegalArgumentException.class, () -> new User(1, "   ", "hash", "salt"));
    }

    @Test
    void testInvalidPasswordHash() {
        assertThrows(IllegalArgumentException.class, () -> new User(1, "user", null, "salt"));
        assertThrows(IllegalArgumentException.class, () -> new User(1, "user", "", "salt"));
        assertThrows(IllegalArgumentException.class, () -> new User(1, "user", "   ", "salt"));
    }

    @Test
    void testSettersAndGettersForKeys() {
        User user = new User(1, "user", "hash", "salt");
        
        user.setEncryptedAESKey("aes");
        user.setEncryptedRSAPublicKey("rsa_pub");
        user.setEncryptedRSAPrivateKey("rsa_priv");
        user.setEncryptedBlowfishKey("blowfish");

        assertEquals("aes", user.getEncryptedAESKey());
        assertEquals("rsa_pub", user.getEncryptedRSAPublicKey());
        assertEquals("rsa_priv", user.getEncryptedRSAPrivateKey());
        assertEquals("blowfish", user.getEncryptedBlowfishKey());
    }

    @Test
    void testEquality() {
        User user1 = new User(1, "user", "hash", "salt");
        User user2 = new User(1, "user", "hash", "salt");
        User user3 = new User(2, "other", "hash", "salt");

        assertEquals(user1, user2);
        assertNotEquals(user1, user3);
        assertEquals(user1.hashCode(), user2.hashCode());
    }
}
