/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import java.io.PrintWriter;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLInvalidAuthorizationSpecException;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;
import javax.sql.DataSource;
import lombok.extern.slf4j.Slf4j;
import org.flywaydb.core.Flyway;
import org.hsqldb.jdbc.JDBCDriver;
import org.springframework.jdbc.datasource.AbstractDataSource;

/**
 * The database with the lesson tables of every learner.
 *
 * <p>Lessons run SQL injection on purpose, so this is an in-memory HSQLDB database apart from the
 * container database: injected SQL cannot reach WebGoat's own tables (users, progress, mail). Each
 * learner has a database user without admin rights that owns only the learner's own schema, so a
 * learner cannot read or change the lesson tables of another learner either.
 */
@Slf4j
public class LessonDatabase implements AutoCloseable {

  static {
    // TEXT tables read and write files on the host; this turns them off in memory databases.
    System.setProperty("textdb.allow_full_path", "false");
  }

  private static final String ADMIN = "SA";
  private static final String ANONYMOUS = "WEBGOAT_ANONYMOUS";
  private static final String LEARNER_PREFIX = "wg_";
  private static final String PASSWORD_CHARS =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  private static final SecureRandom RANDOM = new SecureRandom();

  private final String url;
  private final String adminPassword = randomPassword();
  private final Map<String, String> passwords = new ConcurrentHashMap<>();
  private final Set<String> migrated = ConcurrentHashMap.newKeySet();
  private final DataSource adminDataSource = new AdminDataSource();

  /**
   * Open admin session that keeps the database alive and restores the admin password: the password
   * check function does not cover {@code ALTER USER ... SET PASSWORD DIGEST}.
   */
  private final Connection guardian;

  public LessonDatabase() throws SQLException {
    this("jdbc:hsqldb:mem:webgoat-lessons-" + UUID.randomUUID());
  }

  LessonDatabase(String url) throws SQLException {
    this.url = url;
    this.guardian = DriverManager.getConnection(url, ADMIN, adminPassword);
    // HSQLDB lets every user run ALTER USER ... SET PASSWORD, also for other users, so only the
    // admin may set passwords. SET PASSWORD DIGEST skips this check; login() and adminConnection()
    // restore a password changed that way.
    try (var statement = guardian.createStatement()) {
      statement.setEscapeProcessing(false);
      statement.execute(
          "SET DATABASE PASSWORD CHECK FUNCTION BEGIN ATOMIC RETURN SESSION_USER = '"
              + ADMIN
              + "'; END");
    }
    try (var admin = adminConnection()) {
      createOrResetUser(admin, ANONYMOUS);
    }
  }

  /** Flyway for the lesson tables of the learner, it creates the learner's user and schema first. */
  public Flyway flyway(String username) {
    try {
      provision(username);
    } catch (SQLException e) {
      throw new IllegalStateException("Unable to create the lesson schema of " + username, e);
    }
    return Flyway.configure()
        .configuration(Map.of("driver", JDBCDriver.class.getName()))
        .dataSource(adminDataSource)
        .schemas(username)
        .createSchemas(false)
        .cleanDisabled(false)
        .locations("lessons")
        .load();
  }

  /** A connection as the learner's own database user, with the lesson tables in place. */
  public Connection connect(String username) throws SQLException {
    if (!migrated.contains(username)) {
      synchronized (this) {
        if (!migrated.contains(username)) {
          flyway(username).migrate();
          migrated.add(username);
        }
      }
    }
    return login(learnerUser(username));
  }

  /** A connection as a database user without any rights, used when no learner is logged in. */
  public Connection connectAnonymous() throws SQLException {
    return login(ANONYMOUS);
  }

  /**
   * Creates a database user without rights that lessons can grant rights to, for example {@code
   * UNAUTHORIZED_USER} in the SQL injection lesson.
   */
  public synchronized void createUserIfMissing(String name) throws SQLException {
    var upper = name.toUpperCase(Locale.ROOT);
    if (upper.startsWith(LEARNER_PREFIX.toUpperCase(Locale.ROOT))
        || upper.equals(ADMIN)
        || upper.equals(ANONYMOUS)) {
      throw new IllegalArgumentException("Reserved database user: " + name);
    }
    try (var admin = adminConnection()) {
      if (!userExists(admin, name)) {
        execute(
            admin, "CREATE USER " + quote(name) + " PASSWORD '" + randomPassword() + "'");
      }
    }
  }

  private synchronized void provision(String username) throws SQLException {
    if (username == null || username.isBlank()) {
      throw new IllegalArgumentException("A learner needs a username");
    }
    var user = learnerUser(username);
    try (var admin = adminConnection()) {
      if (!passwords.containsKey(user) || !userExists(admin, user)) {
        createOrResetUser(admin, user);
      }
      var owner = schemaOwner(admin, username);
      if (owner != null && !owner.equals(user)) {
        execute(admin, "DROP SCHEMA " + quote(username) + " CASCADE");
        owner = null;
      }
      if (owner == null) {
        execute(admin, "CREATE SCHEMA " + quote(username) + " AUTHORIZATION " + quote(user));
        migrated.remove(username);
      }
      execute(admin, "ALTER USER " + quote(user) + " SET INITIAL SCHEMA " + quote(username));
    }
  }

  private Connection login(String user) throws SQLException {
    var password = passwords.get(user);
    if (password != null) {
      try {
        return DriverManager.getConnection(url, user, password);
      } catch (SQLInvalidAuthorizationSpecException e) {
        log.warn("Password of lesson database user {} was changed, resetting it", user);
      }
    }
    synchronized (this) {
      try (var admin = adminConnection()) {
        createOrResetUser(admin, user);
      }
    }
    return DriverManager.getConnection(url, user, passwords.get(user));
  }

  private void createOrResetUser(Connection admin, String user) throws SQLException {
    var password = randomPassword();
    if (userExists(admin, user)) {
      execute(admin, "ALTER USER " + quote(user) + " SET PASSWORD '" + password + "'");
    } else {
      execute(admin, "CREATE USER " + quote(user) + " PASSWORD '" + password + "'");
    }
    passwords.put(user, password);
  }

  private Connection adminConnection() throws SQLException {
    try {
      return DriverManager.getConnection(url, ADMIN, adminPassword);
    } catch (SQLInvalidAuthorizationSpecException e) {
      log.warn("Password of the lesson database admin was changed, resetting it");
      synchronized (guardian) {
        execute(guardian, "ALTER USER " + ADMIN + " SET PASSWORD '" + adminPassword + "'");
      }
      return DriverManager.getConnection(url, ADMIN, adminPassword);
    }
  }

  private static boolean userExists(Connection admin, String user) throws SQLException {
    try (var statement =
        admin.prepareStatement(
            "SELECT 1 FROM INFORMATION_SCHEMA.SYSTEM_USERS WHERE USER_NAME = ?")) {
      statement.setString(1, user);
      try (var resultSet = statement.executeQuery()) {
        return resultSet.next();
      }
    }
  }

  private static String schemaOwner(Connection admin, String schema) throws SQLException {
    try (var statement =
        admin.prepareStatement(
            "SELECT SCHEMA_OWNER FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?")) {
      statement.setString(1, schema);
      try (var resultSet = statement.executeQuery()) {
        return resultSet.next() ? resultSet.getString(1) : null;
      }
    }
  }

  private static void execute(Connection connection, String sql) throws SQLException {
    try (var statement = connection.createStatement()) {
      statement.execute(sql);
    }
  }

  static String learnerUser(String username) {
    return LEARNER_PREFIX + username;
  }

  private static String quote(String identifier) {
    return "\"" + identifier.replace("\"", "\"\"") + "\"";
  }

  private static String randomPassword() {
    var password = new StringBuilder(32);
    for (int i = 0; i < 32; i++) {
      password.append(PASSWORD_CHARS.charAt(RANDOM.nextInt(PASSWORD_CHARS.length())));
    }
    return password.toString();
  }

  @Override
  public void close() throws SQLException {
    try {
      execute(guardian, "SHUTDOWN");
    } finally {
      guardian.close();
    }
  }

  private class AdminDataSource extends AbstractDataSource {

    @Override
    public Connection getConnection() throws SQLException {
      return adminConnection();
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
      throw new SQLFeatureNotSupportedException("The lesson database admin has a fixed login");
    }

    @Override
    public PrintWriter getLogWriter() {
      return null;
    }

    @Override
    public Logger getParentLogger() {
      return Logger.getLogger(Logger.GLOBAL_LOGGER_NAME);
    }
  }
}
