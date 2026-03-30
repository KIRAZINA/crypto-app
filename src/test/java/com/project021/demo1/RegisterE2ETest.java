package com.project021.demo1;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ServiceContainer;

class RegisterE2ETest {

    private Database database;

    @AfterEach
    void tearDown() {
        if (database != null) {
            database.close();
        }
        ServiceContainer.reset();
    }

    @Test
    void testRegisterSuccess() {
        ServiceContainer.reset();
        database = new Database();
        CryptoService crypto = new CryptoService();
        UserService userService = new UserService(database, crypto);
        ServiceContainer.inject(database, crypto, userService);

        String username = "reguser_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        String password = "regpass123";

        assertDoesNotThrow(() -> userService.register(username, password));
        assertTrue(database.findByUsername(username).isPresent(), "User should be registered in database");
    }
}
