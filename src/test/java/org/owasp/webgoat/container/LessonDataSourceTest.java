/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.SQLException;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.beans.factory.annotation.Autowired;

class LessonDataSourceTest extends LessonTest {

  @Autowired private LessonDataSource lessonDataSource;

  @Test
  void lessonConnectionUsesTheLearnersOwnDatabaseUser() throws SQLException {
    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement();
        var resultSet = statement.executeQuery("VALUES (CURRENT_USER, CURRENT_SCHEMA)")) {
      assertThat(resultSet.next()).isTrue();
      assertThat(resultSet.getString(1)).isEqualTo("wg_test");
      assertThat(resultSet.getString(2)).isEqualTo("test");
    }
  }

  @Test
  void lessonConnectionCannotReadContainerTables() throws SQLException {
    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement()) {
      assertThatThrownBy(() -> statement.executeQuery("SELECT * FROM CONTAINER.WEB_GOAT_USER"))
          .hasMessageContaining("user lacks privilege or object not found");
      assertThatThrownBy(
              () -> statement.executeUpdate("UPDATE CONTAINER.WEB_GOAT_USER SET role = 'x'"))
          .isInstanceOf(SQLException.class);
    }
    assertThatThrownBy(() -> lessonDataSource.getConnection("SA", ""))
        .isInstanceOf(SQLException.class);
  }

  @Test
  void injectedSqlCannotReadContainerUsers() throws Exception {
    mockMvc
        .perform(
            post("/SqlInjection/attack5")
                .param("query", "SELECT username, password FROM CONTAINER.WEB_GOAT_USER"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", Matchers.is(false)))
        .andExpect(jsonPath("$.output", Matchers.containsString("object not found")));
  }
}
