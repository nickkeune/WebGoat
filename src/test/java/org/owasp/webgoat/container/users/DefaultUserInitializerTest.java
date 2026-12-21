/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class DefaultUserInitializerTest {

  private static final String ADMIN = DefaultUserInitializer.ADMIN_USERNAME;

  private final Map<String, WebGoatUser> users = new HashMap<>();
  private UserRepository userRepository;
  private UserService userService;

  @BeforeEach
  void setUp() {
    userRepository = mock(UserRepository.class);
    userService = mock(UserService.class);
    when(userRepository.existsByUsername(any()))
        .thenAnswer(invocation -> users.containsKey(invocation.<String>getArgument(0)));
    when(userRepository.findByUsername(any()))
        .thenAnswer(invocation -> users.get(invocation.<String>getArgument(0)));
    when(userRepository.save(any()))
        .thenAnswer(
            invocation -> {
              WebGoatUser user = invocation.getArgument(0);
              users.put(user.getUsername(), user);
              return user;
            });
  }

  private DefaultUserInitializer initializer(String configuredPassword) {
    return new DefaultUserInitializer(userRepository, userService, configuredPassword);
  }

  @Test
  @DisplayName("the admin is created with the configured password")
  void createsAdminWithConfiguredPassword() {
    initializer("s3cret-from-env").run(null);

    assertThat(users.get(ADMIN).getPassword()).isEqualTo("s3cret-from-env");
    assertThat(users.get(ADMIN).getRole()).isEqualTo(WebGoatUser.ROLE_ADMIN);
  }

  @Test
  @DisplayName("without a configured password the admin gets a random one, never 'webgoat'")
  void generatesRandomAdminPassword() {
    initializer("").run(null);
    var first = users.remove(ADMIN).getPassword();
    initializer(null).run(null);
    var second = users.get(ADMIN).getPassword();

    assertThat(first).hasSizeGreaterThanOrEqualTo(20).isNotEqualTo("webgoat");
    assertThat(second).hasSizeGreaterThanOrEqualTo(20).isNotEqualTo(first);
  }

  @Test
  @DisplayName("a restart keeps a changed admin password; the old default does not come back")
  void restartKeepsChangedAdminPassword() {
    initializer("initial").run(null);
    users.put(ADMIN, new WebGoatUser(ADMIN, "changed-by-operator", WebGoatUser.ROLE_ADMIN));

    initializer("initial").run(null);
    initializer("").run(null);

    assertThat(users.get(ADMIN).getPassword())
        .isEqualTo("changed-by-operator")
        .isNotEqualTo("webgoat")
        .isNotEqualTo("initial");
  }

  @Test
  @DisplayName("a restart restores the admin role and the path, but keeps the password")
  void keepsAdminPathAndPassword() {
    var admin = new WebGoatUser(ADMIN, "changed", WebGoatUser.ROLE_USER);
    admin.setTrack("developer");
    admin.setTrackChosen(true);
    users.put(ADMIN, admin);
    users.put("webgoat-user", new WebGoatUser("webgoat-user", "x"));

    initializer("configured").run(null);

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getPassword()).isEqualTo("changed");
    assertThat(saved.getValue().getRole()).isEqualTo(WebGoatUser.ROLE_ADMIN);
    assertThat(saved.getValue().getTrack()).isEqualTo("developer");
    assertThat(saved.getValue().isTrackChosen()).isTrue();
  }

  @Test
  @DisplayName("an existing admin with the admin role is not written at all")
  void existingAdminUntouched() {
    users.put(ADMIN, new WebGoatUser(ADMIN, "kept", WebGoatUser.ROLE_ADMIN));
    users.put("webgoat-user", new WebGoatUser("webgoat-user", "x"));

    initializer("configured").run(null);

    verify(userRepository, never()).save(any());
    assertThat(users.get(ADMIN).getPassword()).isEqualTo("kept");
  }
}
