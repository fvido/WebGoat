/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.not;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.SQLException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.owasp.webgoat.container.users.UserRepository;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

class LessonDataSourceTest extends LessonTest {

  private static final String VICTIM = "lesson-db-victim";
  private static final String VICTIM_PASSWORD = "victim-secret-password";

  @Autowired private LessonDataSource lessonDataSource;
  @Autowired private UserRepository userRepository;

  @BeforeEach
  void addVictim() {
    userRepository.save(new WebGoatUser(VICTIM, VICTIM_PASSWORD));
  }

  @Test
  void lessonInjectionCannotReadPlatformAccounts() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/assignment5a")
                .param("account", "Smith' UNION SELECT 1, username, password, role, 'x', 'x', 1")
                .param("operator", "FROM")
                .param("injection", "CONTAINER.web_goat_user --"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted").value(false))
        .andExpect(jsonPath("$.output", not(containsString(VICTIM_PASSWORD))))
        .andExpect(jsonPath("$.output", containsString("user lacks privilege or object not found")));
  }

  @Test
  void lessonConnectionCannotChangePlatformAccounts() throws Exception {
    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement()) {
      assertThatThrownBy(
              () ->
                  statement.executeUpdate(
                      "UPDATE CONTAINER.web_goat_user SET password = 'hacked'"))
          .isInstanceOf(SQLException.class)
          .hasMessageContaining("user lacks privilege or object not found");
    }
    assertThat(userRepository.findByUsername(VICTIM).getPassword()).isEqualTo(VICTIM_PASSWORD);
  }

  @Test
  void lessonConnectionStillOwnsLearnerSchema() throws Exception {
    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement()) {
      statement.execute("CREATE TABLE lesson_db_test(id INT)");
      statement.execute("INSERT INTO lesson_db_test VALUES (1)");
      statement.execute("DROP TABLE lesson_db_test");
      try (var resultSet = statement.executeQuery("SELECT COUNT(*) FROM user_data")) {
        assertThat(resultSet.next()).isTrue();
        assertThat(resultSet.getInt(1)).isPositive();
      }
    }
  }

  @Test
  void resetRestoresDroppedLearnerSchema() throws Exception {
    var user = (WebGoatUser) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement()) {
      statement.execute("DROP SCHEMA \"" + user.getUsername() + "\" CASCADE");
    }

    mockMvc
        .perform(MockMvcRequestBuilders.get("/service/restartlesson.mvc/SqlInjection"))
        .andExpect(status().isOk());

    try (var connection = lessonDataSource.getConnection();
        var statement = connection.createStatement();
        var resultSet = statement.executeQuery("SELECT COUNT(*) FROM user_data")) {
      assertThat(resultSet.next()).isTrue();
      assertThat(resultSet.getInt(1)).isPositive();
    }
  }

  @Test
  void lessonConnectionRequiresLoggedInUser() {
    var context = SecurityContextHolder.getContext();
    SecurityContextHolder.clearContext();
    try {
      assertThatThrownBy(() -> lessonDataSource.getConnection()).isInstanceOf(SQLException.class);
    } finally {
      SecurityContextHolder.setContext(context);
    }
  }
}
