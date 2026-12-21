/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationVersion;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class PasswordHashMigrationTest {

  @Test
  void plainTextPasswordsAreMarkedForTheDelegatingPasswordEncoder() {
    var dataSource =
        new DriverManagerDataSource("jdbc:hsqldb:mem:" + UUID.randomUUID(), "sa", "");
    dataSource.setDriverClassName("org.hsqldb.jdbc.JDBCDriver");
    var flyway =
        Flyway.configure().dataSource(dataSource).schemas("container").locations("db/container");
    flyway.target(MigrationVersion.fromVersion("6")).load().migrate();
    var jdbc = new JdbcTemplate(dataSource);
    jdbc.update(
        "INSERT INTO CONTAINER.web_goat_user (username, password, role) VALUES (?, ?, ?)",
        "learner",
        "plain-text",
        "WEBGOAT_USER");

    flyway.target(MigrationVersion.LATEST).load().migrate();

    assertThat(
            jdbc.queryForObject(
                "SELECT password FROM CONTAINER.web_goat_user WHERE username = 'learner'",
                String.class))
        .isEqualTo("{noop}plain-text");
  }
}
