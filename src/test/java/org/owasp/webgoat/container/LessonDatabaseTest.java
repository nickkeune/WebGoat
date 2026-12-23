/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LessonDatabaseTest {

  private LessonDatabase lessonDatabase;

  @BeforeEach
  void setUp() throws SQLException {
    lessonDatabase = new LessonDatabase("jdbc:hsqldb:mem:lesson-test-" + UUID.randomUUID());
    lessonDatabase.flyway("alice1").migrate();
    lessonDatabase.flyway("bob123").migrate();
  }

  @AfterEach
  void tearDown() throws SQLException {
    lessonDatabase.close();
  }

  private static String queryString(Connection connection, String sql) throws SQLException {
    try (var statement = connection.createStatement();
        var resultSet = statement.executeQuery(sql)) {
      return resultSet.next() ? resultSet.getString(1) : null;
    }
  }

  private static void execute(Connection connection, String sql) throws SQLException {
    try (var statement = connection.createStatement()) {
      statement.execute(sql);
    }
  }

  @Test
  @DisplayName("a learner reads and changes the lesson tables in the learner's own schema")
  void ownSchema() throws SQLException {
    try (var alice = lessonDatabase.connect("alice1")) {
      assertThat(queryString(alice, "VALUES CURRENT_SCHEMA")).isEqualTo("alice1");
      assertThat(queryString(alice, "SELECT COUNT(*) FROM employees")).isNotEqualTo("0");
      execute(alice, "UPDATE employees SET salary = 1");
      execute(alice, "ALTER TABLE employees ADD COLUMN phone VARCHAR(20)");
      execute(alice, "DROP TABLE access_log");
    }
    try (var bob = lessonDatabase.connect("bob123")) {
      assertThat(queryString(bob, "SELECT MAX(salary) FROM employees")).isNotEqualTo("1");
      assertThat(queryString(bob, "SELECT COUNT(*) FROM access_log")).isNotNull();
    }
  }

  @Test
  @DisplayName("a learner has no rights on the schema of another learner")
  void otherSchema() throws SQLException {
    try (var alice = lessonDatabase.connect("alice1")) {
      assertThatThrownBy(() -> queryString(alice, "SELECT COUNT(*) FROM \"bob123\".employees"))
          .hasMessageContaining("user lacks privilege or object not found");
      assertThatThrownBy(() -> execute(alice, "DROP TABLE \"bob123\".employees"))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(() -> execute(alice, "CREATE TABLE \"bob123\".x (a INT)"))
          .isInstanceOf(SQLException.class);
      execute(alice, "SET SCHEMA \"bob123\"");
      assertThatThrownBy(() -> queryString(alice, "SELECT COUNT(*) FROM employees"))
          .hasMessageContaining("user lacks privilege or object not found");
    }
  }

  @Test
  @DisplayName("the lesson database has no container tables")
  void noContainerTables() throws SQLException {
    try (var alice = lessonDatabase.connect("alice1")) {
      assertThatThrownBy(() -> queryString(alice, "SELECT * FROM CONTAINER.WEB_GOAT_USER"))
          .hasMessageContaining("user lacks privilege or object not found");
    }
  }

  @Test
  @DisplayName("a learner cannot use admin statements, Java functions or TEXT tables")
  void noAdminRights() throws SQLException {
    try (var alice = lessonDatabase.connect("alice1")) {
      assertThat(
              queryString(
                  alice,
                  "SELECT ADMIN FROM INFORMATION_SCHEMA.SYSTEM_USERS WHERE USER_NAME = 'wg_alice1'"))
          .isEqualTo("FALSE");
      for (var sql :
          new String[] {
            "CREATE USER hacker PASSWORD 'x' ADMIN",
            "GRANT DBA TO \"wg_alice1\"",
            "CREATE SCHEMA hacker",
            "SCRIPT 'dump.sql'",
            "SHUTDOWN",
            "CREATE TEXT TABLE leak (a VARCHAR(1000))",
            "CREATE FUNCTION prop(k VARCHAR(100)) RETURNS VARCHAR(100) LANGUAGE JAVA"
                + " EXTERNAL NAME 'CLASSPATH:java.lang.System.getProperty'"
          }) {
        assertThatThrownBy(() -> execute(alice, sql)).as(sql).isInstanceOf(SQLException.class);
      }
    }
  }

  @Test
  @DisplayName("a learner cannot change any database password")
  void passwordChanges() throws SQLException {
    lessonDatabase.createUserIfMissing("UNAUTHORIZED_USER");
    try (var alice = lessonDatabase.connect("alice1")) {
      for (var sql :
          new String[] {
            "ALTER USER \"wg_bob123\" SET PASSWORD 'x'",
            "ALTER USER SA SET PASSWORD 'x'",
            "ALTER USER UNAUTHORIZED_USER SET PASSWORD 'x'",
            "SET PASSWORD 'x'",
            "SET DATABASE PASSWORD CHECK FUNCTION NONE"
          }) {
        assertThatThrownBy(() -> execute(alice, sql)).as(sql).isInstanceOf(SQLException.class);
      }
    }
    try (var bob = lessonDatabase.connect("bob123")) {
      assertThat(queryString(bob, "VALUES CURRENT_USER")).isEqualTo("wg_bob123");
    }
    lessonDatabase.flyway("alice1").clean();
    lessonDatabase.flyway("alice1").migrate();
  }

  @Test
  @DisplayName("a password digest set by a learner does not lock anyone out")
  void passwordDigestChanges() throws SQLException {
    var digest = "9dd4e461268c8034f5c8564e155c67a6";
    try (var alice = lessonDatabase.connect("alice1")) {
      execute(alice, "ALTER USER \"wg_bob123\" SET PASSWORD DIGEST '" + digest + "'");
      execute(alice, "ALTER USER SA SET PASSWORD DIGEST '" + digest + "'");
      execute(alice, "SET PASSWORD DIGEST '" + digest + "'");
    }
    try (var alice = lessonDatabase.connect("alice1")) {
      assertThat(queryString(alice, "VALUES CURRENT_USER")).isEqualTo("wg_alice1");
    }
    try (var bob = lessonDatabase.connect("bob123")) {
      assertThat(queryString(bob, "VALUES CURRENT_USER")).isEqualTo("wg_bob123");
    }
    lessonDatabase.flyway("alice1").clean();
    lessonDatabase.flyway("alice1").migrate();
  }

  @Test
  @DisplayName("a learner grants rights on the learner's own table to UNAUTHORIZED_USER")
  void grantToUnauthorizedUser() throws SQLException {
    lessonDatabase.createUserIfMissing("UNAUTHORIZED_USER");
    lessonDatabase.createUserIfMissing("UNAUTHORIZED_USER");
    try (var alice = lessonDatabase.connect("alice1")) {
      execute(alice, "grant select on grant_rights to unauthorized_user");
      assertThat(
              queryString(
                  alice,
                  "SELECT TABLE_SCHEMA FROM INFORMATION_SCHEMA.TABLE_PRIVILEGES"
                      + " WHERE TABLE_NAME = 'GRANT_RIGHTS' AND GRANTEE = 'UNAUTHORIZED_USER'"))
          .isEqualTo("alice1");
    }
    try (var bob = lessonDatabase.connect("bob123")) {
      assertThat(
              queryString(
                  bob,
                  "SELECT TABLE_SCHEMA FROM INFORMATION_SCHEMA.TABLE_PRIVILEGES"
                      + " WHERE TABLE_NAME = 'GRANT_RIGHTS' AND GRANTEE = 'UNAUTHORIZED_USER'"))
          .isNull();
    }
    assertThatThrownBy(() -> lessonDatabase.createUserIfMissing("SA"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> lessonDatabase.createUserIfMissing("wg_bob123"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  @DisplayName("without a learner the connection has no rights")
  void anonymous() throws SQLException {
    try (var anonymous = lessonDatabase.connectAnonymous()) {
      assertThat(queryString(anonymous, "VALUES 1")).isEqualTo("1");
      assertThatThrownBy(() -> queryString(anonymous, "SELECT COUNT(*) FROM \"alice1\".employees"))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(() -> execute(anonymous, "CREATE TABLE PUBLIC.x (a INT)"))
          .isInstanceOf(SQLException.class);
    }
  }
}
