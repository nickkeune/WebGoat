/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import java.io.PrintWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.logging.Logger;
import javax.sql.DataSource;
import org.owasp.webgoat.container.lessons.LessonConnectionInvocationHandler;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.springframework.jdbc.datasource.ConnectionProxy;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Connections to the {@link LessonDatabase} as the database user of the logged-in learner, which
 * only has rights on the learner's own schema. Without a logged-in learner the connection has no
 * rights at all.
 */
public class LessonDataSource implements DataSource {

  private final LessonDatabase lessonDatabase;

  public LessonDataSource(LessonDatabase lessonDatabase) {
    this.lessonDatabase = lessonDatabase;
  }

  @Override
  public Connection getConnection() throws SQLException {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication == null || !(authentication.getPrincipal() instanceof WebGoatUser user)) {
      return lessonDatabase.connectAnonymous();
    }
    var targetConnection = lessonDatabase.connect(user.getUsername());
    return (Connection)
        Proxy.newProxyInstance(
            ConnectionProxy.class.getClassLoader(),
            new Class[] {ConnectionProxy.class},
            new LessonConnectionInvocationHandler(targetConnection));
  }

  @Override
  public Connection getConnection(String username, String password) throws SQLException {
    throw new SQLFeatureNotSupportedException("Lesson connections use the learner's own login");
  }

  @Override
  public PrintWriter getLogWriter() {
    return null;
  }

  @Override
  public void setLogWriter(PrintWriter out) {}

  @Override
  public void setLoginTimeout(int seconds) {}

  @Override
  public int getLoginTimeout() {
    return 0;
  }

  @Override
  public Logger getParentLogger() {
    return Logger.getLogger(Logger.GLOBAL_LOGGER_NAME);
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
