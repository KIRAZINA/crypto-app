package com.project021.demo1.utils;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;

public class ServiceContainer {
    private static Database database;
    private static CryptoService cryptoService;
    private static UserService userService;

    public static synchronized void init() {
        if (database == null) {
            database = new Database();
            cryptoService = new CryptoService();
            userService = new UserService(database, cryptoService);
        }
    }
    
    // For testing purposes
    public static synchronized void inject(Database db, CryptoService crypto, UserService user) {
        database = db;
        cryptoService = crypto;
        userService = user;
    }
    
    public static synchronized void reset() {
        database = null;
        cryptoService = null;
        userService = null;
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
}
