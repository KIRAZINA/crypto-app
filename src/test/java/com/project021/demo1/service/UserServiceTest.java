package com.project021.demo1.service;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Optional;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mindrot.jbcrypt.BCrypt;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private Database database;

    @Mock
    private CryptoService cryptoService;

    @Captor
    private ArgumentCaptor<User> userCaptor;

    private UserService userService;

    @BeforeEach
    void setUp() {
        userService = new UserService(database, cryptoService);
    }

    @Test
    void testRegisterNewUser() throws Exception {
        String username = "newuser";
        String password = "password123";
        String salt = "salt123";
        SecretKey mockKey = new SecretKeySpec(new byte[16], "AES");
        KeyPair mockKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();

        when(database.findByUsername(username)).thenReturn(Optional.empty());
        when(cryptoService.generateSalt()).thenReturn(salt);
        when(cryptoService.deriveMasterKey(any(char[].class), anyString())).thenReturn(mockKey);
        when(cryptoService.generateAESKey()).thenReturn(mockKey);
        when(cryptoService.generateRSAKeyPair()).thenReturn(mockKeyPair);
        when(cryptoService.generateBlowfishKey()).thenReturn(mockKey);
        when(cryptoService.encryptWithMasterKey(any(), any(), any())).thenReturn("encrypted_key");
        when(database.save(any(User.class))).thenAnswer(invocation -> {
            User u = invocation.getArgument(0);
            return new User(1, u.getUsername(), u.getPasswordHash(), u.getSalt());
        });

        assertDoesNotThrow(() -> userService.register(username, password));

        verify(database).save(userCaptor.capture());
        User savedUser = userCaptor.getValue();
        assertNotNull(savedUser.getEncryptedAESKey());
        assertNotNull(savedUser.getEncryptedRSAPublicKey());
        assertNotNull(savedUser.getEncryptedRSAPrivateKey());
        assertNotNull(savedUser.getEncryptedBlowfishKey());
        assertNotNull(savedUser.getEncryptedFileKey(), "File encryption key must be generated and set");

        verify(database, never()).updateKeys(any(User.class));
    }

    @Test
    void testRegisterExistingUser() throws Exception {
        String username = "existing";
        
        when(database.findByUsername(username)).thenReturn(Optional.of(new User(1, username, "hash", "salt")));

        assertThrows(IllegalArgumentException.class, () -> userService.register(username, "password123"));
        verify(database, never()).save(any());
    }

    @Test
    void testLoginSuccess() {
        String username = "user";
        String password = "password";
        String salt = BCrypt.gensalt();
        String hash = BCrypt.hashpw(password, salt);
        User user = new User(1, username, hash, "salt");

        when(database.findByUsername(username)).thenReturn(Optional.of(user));

        User loggedIn = userService.login(username, password);
        assertNotNull(loggedIn);
        assertEquals(username, loggedIn.getUsername());
    }

    @Test
    void testLoginFailure() {
        String username = "user";
        String password = "password";
        String salt = BCrypt.gensalt();
        String hash = BCrypt.hashpw("wrong", salt); // Hash of wrong password
        User user = new User(1, username, hash, "salt");

        when(database.findByUsername(username)).thenReturn(Optional.of(user));

        User loggedIn = userService.login(username, password);
        assertNull(loggedIn);
    }
    
    @Test
    void testLoginWithCharPassword() {
        String username = "charuser";
        String password = "password123";
        String salt = BCrypt.gensalt();
        String hash = BCrypt.hashpw(password, salt);
        User user = new User(1, username, hash, "salt");

        when(database.findByUsername(username)).thenReturn(Optional.of(user));

        char[] buffer = password.toCharArray();
        User loggedIn = userService.login(username, buffer);

        assertNotNull(loggedIn);
        assertEquals(password, new String(buffer),
                "UserService must leave wiping caller-owned buffers to the caller");
    }

    @Test
    void testLoginUserNotFound() {
        when(database.findByUsername("unknown")).thenReturn(Optional.empty());
        assertNull(userService.login("unknown", "pass"));
    }
}
