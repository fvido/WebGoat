/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import java.io.PrintWriter;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.logging.Logger;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Data source for lessons. Every learner gets a database user without admin rights which only owns
 * the learner's own lesson schema, so SQL injected in a lesson cannot reach the platform tables
 * (CONTAINER schema) or another learner's schema.
 */
public class LessonDataSource implements DataSource {

  private static final String LESSON_USER_PREFIX = "LESSON_";

  private final DataSource adminDataSource;
  private final String url;
  private final Function<String, Flyway> flywayLessons;
  private final Map<String, String> passwords = new ConcurrentHashMap<>();
  private final SecureRandom random = new SecureRandom();

  public LessonDataSource(
      DataSource adminDataSource, String url, Function<String, Flyway> flywayLessons) {
    this.adminDataSource = adminDataSource;
    this.url = url;
    this.flywayLessons = flywayLessons;
  }

  @Override
  public Connection getConnection() throws SQLException {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication == null
        || !(authentication.getPrincipal() instanceof WebGoatUser user)) {
      throw new SQLException("Lesson database connections require a logged in user");
    }
    var username = user.getUsername();
    try {
      return connect(username);
    } catch (SQLException e) {
      if (e.getSQLState() == null || !e.getSQLState().startsWith("28")) {
        throw e;
      }
      // The password was changed outside this data source, set a new one.
      passwords.remove(username);
      return connect(username);
    }
  }

  private Connection connect(String username) throws SQLException {
    return DriverManager.getConnection(url, lessonUser(username), passwordFor(username));
  }

  private synchronized String passwordFor(String username) throws SQLException {
    var password = passwords.get(username);
    if (password == null) {
      password = prepareLessonUser(username);
      passwords.put(username, password);
    }
    return password;
  }

  /** Creates the learner's database user and lesson schema, owned by that user. */
  public void createLessonSchema(String username) throws SQLException {
    passwordFor(username);
  }

  /**
   * Restores the learner's lesson tables. The schema is recreated first when the learner dropped it,
   * as lesson SQL may do.
   */
  public void resetLessonSchema(String username) throws SQLException {
    passwordFor(username);
    boolean recreated;
    synchronized (this) {
      try (var connection = adminDataSource.getConnection();
          var statement = connection.createStatement()) {
        recreated = ensureLessonSchema(connection, statement, username);
      }
    }
    if (!recreated) {
      var flyway = flywayLessons.apply(username);
      flyway.clean();
      flyway.migrate();
    }
  }

  private String prepareLessonUser(String username) throws SQLException {
    var lessonUser = lessonUser(username);
    var password = HexFormat.of().formatHex(nextBytes());
    try (var connection = adminDataSource.getConnection();
        var statement = connection.createStatement()) {
      var userExists = false;
      try (var query =
          connection.prepareStatement(
              "SELECT 1 FROM INFORMATION_SCHEMA.SYSTEM_USERS WHERE USER_NAME = ?")) {
        query.setString(1, lessonUser);
        try (var resultSet = query.executeQuery()) {
          userExists = resultSet.next();
        }
      }
      if (userExists) {
        statement.execute(
            "ALTER USER " + quote(lessonUser) + " SET PASSWORD '" + password + "'");
      } else {
        statement.execute("CREATE USER " + quote(lessonUser) + " PASSWORD '" + password + "'");
      }
      ensureLessonSchema(connection, statement, username);
    }
    return password;
  }

  /**
   * Makes sure the learner's schema exists, is owned by the lesson user and is its initial schema.
   *
   * @return true when the schema was (re)created and migrated
   */
  private boolean ensureLessonSchema(Connection connection, Statement statement, String username)
      throws SQLException {
    var lessonUser = lessonUser(username);
    String owner = null;
    try (var query =
        connection.prepareStatement(
            "SELECT SCHEMA_OWNER FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?")) {
      query.setString(1, username);
      try (var resultSet = query.executeQuery()) {
        if (resultSet.next()) {
          owner = resultSet.getString(1);
        }
      }
    }
    var recreate = !lessonUser.equals(owner);
    if (recreate) {
      // Schemas created before lessons had their own database user are owned by DBA, HSQLDB
      // cannot change the owner of a schema, so recreate it with fresh lesson data.
      if (owner != null) {
        statement.execute("DROP SCHEMA " + quote(username) + " CASCADE");
      }
      statement.execute(
          "CREATE SCHEMA " + quote(username) + " AUTHORIZATION " + quote(lessonUser));
      flywayLessons.apply(username).migrate();
    }
    // Dropping a schema resets the initial schema of its users.
    statement.execute(
        "ALTER USER " + quote(lessonUser) + " SET INITIAL SCHEMA " + quote(username));
    return recreate;
  }

  private byte[] nextBytes() {
    var bytes = new byte[24];
    random.nextBytes(bytes);
    return bytes;
  }

  private static String lessonUser(String username) {
    return LESSON_USER_PREFIX + username;
  }

  private static String quote(String identifier) {
    return "\"" + identifier.replace("\"", "\"\"") + "\"";
  }

  @Override
  public Connection getConnection(String username, String password) throws SQLException {
    throw new SQLFeatureNotSupportedException("Lesson connections always use the learner's user");
  }

  @Override
  public PrintWriter getLogWriter() throws SQLException {
    return adminDataSource.getLogWriter();
  }

  @Override
  public void setLogWriter(PrintWriter out) throws SQLException {
    adminDataSource.setLogWriter(out);
  }

  @Override
  public void setLoginTimeout(int seconds) throws SQLException {
    adminDataSource.setLoginTimeout(seconds);
  }

  @Override
  public int getLoginTimeout() throws SQLException {
    return adminDataSource.getLoginTimeout();
  }

  @Override
  public Logger getParentLogger() throws SQLFeatureNotSupportedException {
    return adminDataSource.getParentLogger();
  }

  @Override
  public <T> T unwrap(Class<T> clazz) throws SQLException {
    if (clazz.isInstance(this)) {
      return clazz.cast(this);
    }
    throw new SQLException("LessonDataSource does not wrap " + clazz.getName());
  }

  @Override
  public boolean isWrapperFor(Class<?> clazz) {
    return clazz.isInstance(this);
  }
}
