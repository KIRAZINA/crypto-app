package com.project021.demo1.utils;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.service.UserService;

public class ServiceContainer {
    private static Database database;
    private static CryptoService cryptoService;
    private static UserService userService;
    private static FileEncryptionService fileEncryptionService;

    public static synchronized void init() {
        if (database == null) {
            database = new Database();
            cryptoService = new CryptoService();
            fileEncryptionService = new FileEncryptionService();
            userService = new UserService(database, cryptoService);
        }
    }

    // For testing purposes
    public static synchronized void inject(Database db, CryptoService crypto, UserService user) {
        database = db;
        cryptoService = crypto;
        fileEncryptionService = new FileEncryptionService();
        userService = user;
    }

    // For testing purposes - full injection
    public static synchronized void inject(Database db, CryptoService crypto, UserService user, FileEncryptionService fileEnc) {
        database = db;
        cryptoService = crypto;
        userService = user;
        fileEncryptionService = fileEnc;
    }

    public static synchronized void reset() {
        database = null;
        cryptoService = null;
        userService = null;
        fileEncryptionService = null;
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

    public static FileEncryptionService getFileEncryptionService() {
        return fileEncryptionService;
    }
}
