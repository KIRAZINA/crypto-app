package com.project021.demo1.utils;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.service.VaultService;

public class ServiceContainer {
    private static Database database;
    private static CryptoService cryptoService;
    private static UserService userService;
    private static VaultService vaultService;
    private static FileEncryptionService fileEncryptionService;
    private static ExecutorService databaseExecutor;
    private static final AtomicInteger WORKER_COUNTER = new AtomicInteger();

    public static synchronized void init() {
        if (database == null) {
            database = new Database();
            cryptoService = new CryptoService();
            fileEncryptionService = new FileEncryptionService();
            userService = new UserService(database, cryptoService);
            vaultService = new VaultService(database, cryptoService);
        }
        if (databaseExecutor == null) {
            databaseExecutor = createExecutor();
        }
    }

    // For testing purposes
    public static synchronized void inject(Database db, CryptoService crypto, UserService user) {
        inject(db, crypto, user, new FileEncryptionService());
    }

    // For testing purposes - full injection
    public static synchronized void inject(Database db, CryptoService crypto, UserService user, FileEncryptionService fileEnc) {
        database = db;
        cryptoService = crypto;
        userService = user;
        fileEncryptionService = fileEnc;
        vaultService = db != null && crypto != null ? new VaultService(db, crypto) : null;
        if (databaseExecutor == null) {
            databaseExecutor = createExecutor();
        }
    }

    // For testing purposes - full injection including managed executor
    public static synchronized void inject(Database db, CryptoService crypto, UserService user,
                                           FileEncryptionService fileEnc, ExecutorService executor) {
        database = db;
        cryptoService = crypto;
        userService = user;
        fileEncryptionService = fileEnc;
        vaultService = db != null && crypto != null ? new VaultService(db, crypto) : null;
        databaseExecutor = executor;
    }

    public static synchronized void reset() {
        shutdownExecutor();
        database = null;
        cryptoService = null;
        userService = null;
        vaultService = null;
        fileEncryptionService = null;
    }

    public static synchronized void shutdownExecutor() {
        if (databaseExecutor != null) {
            databaseExecutor.shutdownNow();
            databaseExecutor = null;
        }
    }

    public static Database getDatabase() {
        return database;
    }

    public static CryptoService getCryptoService() {
        return cryptoService;
    }

    public static UserService getUserService() {
        return userService;
    }

    public static VaultService getVaultService() {
        return vaultService;
    }

    public static FileEncryptionService getFileEncryptionService() {
        return fileEncryptionService;
    }

    public static ExecutorService getDatabaseExecutor() {
        return databaseExecutor;
    }

    private static ExecutorService createExecutor() {
        return Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable,
                    "crypto-app-worker-" + WORKER_COUNTER.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        });
    }
}
