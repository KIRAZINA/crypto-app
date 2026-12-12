package com.project021.demo1.database;

import java.sql.Connection;
import java.sql.SQLException;

/**
 * Work executed inside a single database transaction.
 *
 * <p>The supplied {@link Connection} already has auto-commit disabled. Returning
 * normally commits the transaction; throwing rolls it back.</p>
 *
 * @param <T> result type produced by the transaction
 */
@FunctionalInterface
public interface SqlTransactionCallback<T> {

    T execute(Connection connection) throws SQLException;
}
