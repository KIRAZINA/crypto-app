package com.project021.demo1.utils;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.junit.jupiter.api.Assertions.*;

class ServiceContainerTest {

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private UserService userService;

    private AutoCloseable closeable;

    @BeforeEach
    void setUp() {
        closeable = MockitoAnnotations.openMocks(this);
        ServiceContainer.reset();
    }

    @AfterEach
    void tearDown() throws Exception {
        ServiceContainer.reset();
        closeable.close();
    }

    @Test
    void testInit() {
        ServiceContainer.init();
        assertNotNull(ServiceContainer.getDatabase());
        assertNotNull(ServiceContainer.getCryptoService());
        assertNotNull(ServiceContainer.getUserService());
    }

    @Test
    void testInject() {
        ServiceContainer.inject(database, cryptoService, userService);
        assertEquals(database, ServiceContainer.getDatabase());
        assertEquals(cryptoService, ServiceContainer.getCryptoService());
        assertEquals(userService, ServiceContainer.getUserService());
    }

    @Test
    void testReset() {
        ServiceContainer.inject(database, cryptoService, userService);
        ServiceContainer.reset();
        assertNull(ServiceContainer.getDatabase());
        assertNull(ServiceContainer.getCryptoService());
        assertNull(ServiceContainer.getUserService());
    }
}
