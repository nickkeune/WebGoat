/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class DefaultUserInitializerTest {

  @Mock private UserRepository userRepository;
  @Mock private UserService userService;
  private final PasswordEncoder passwordEncoder =
      PasswordEncoderFactories.createDelegatingPasswordEncoder();
  private DefaultUserInitializer initializer;

  @BeforeEach
  void setUp() {
    initializer = new DefaultUserInitializer(userRepository, userService, passwordEncoder);
  }

  @Test
  @DisplayName("a restart resets the admin's password and role, but keeps the path the admin follows")
  void keepsAdminPath() {
    var admin = new WebGoatUser("webgoat-admin", "changed", WebGoatUser.ROLE_USER);
    admin.setTrack("developer");
    admin.setTrackChosen(true);
    when(userRepository.existsByUsername("webgoat-admin")).thenReturn(true);
    when(userRepository.findByUsername("webgoat-admin")).thenReturn(admin);
    when(userRepository.existsByUsername("webgoat-user")).thenReturn(true);

    initializer.run(null);

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getPassword()).startsWith("{bcrypt}");
    assertThat(passwordEncoder.matches("webgoat", saved.getValue().getPassword())).isTrue();
    verify(userService).hashPlainTextPasswords();
    assertThat(saved.getValue().getRole()).isEqualTo(WebGoatUser.ROLE_ADMIN);
    assertThat(saved.getValue().getTrack()).isEqualTo("developer");
    assertThat(saved.getValue().isTrackChosen()).isTrue();
  }
}
