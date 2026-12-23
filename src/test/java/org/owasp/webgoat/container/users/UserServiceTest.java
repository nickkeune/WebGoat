/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.mockito.ArgumentMatchers.any;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.function.Function;
import org.assertj.core.api.Assertions;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.webgoat.container.mailbox.MailboxRepository;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

  @Mock private UserRepository userRepository;
  @Mock private UserProgressRepository userTrackerRepository;
  @Mock private Function<String, Flyway> flywayLessons;
  @Mock private MailboxRepository mailboxRepository;

  private final PasswordEncoder passwordEncoder =
      PasswordEncoderFactories.createDelegatingPasswordEncoder();

  private UserService userService() {
    return new UserService(
        userRepository,
        userTrackerRepository,
        flywayLessons,
        List.of(),
        mailboxRepository,
        passwordEncoder);
  }

  @Test
  void shouldThrowExceptionWhenUserIsNotFound() {
    when(userRepository.findByUsername(any())).thenReturn(null);
    UserService userService = userService();
    Assertions.assertThatThrownBy(() -> userService.loadUserByUsername("unknown"))
        .isInstanceOf(UsernameNotFoundException.class);
  }

  @Test
  void addUserStoresBcryptHash() {
    when(flywayLessons.apply("newuser")).thenReturn(mock(Flyway.class));
    when(userRepository.save(any())).thenAnswer(invocation -> invocation.getArgument(0));
    userService().addUser("newuser", "secret123");

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getPassword()).startsWith("{bcrypt}").doesNotContain("secret123");
    assertThat(passwordEncoder.matches("secret123", saved.getValue().getPassword())).isTrue();
  }

  @Test
  void resetPasswordStoresBcryptHash() {
    var existing = new WebGoatUser("someone", "{noop}old", WebGoatUser.ROLE_USER);
    existing.setTrack("developer");
    when(userRepository.findByUsername("someone")).thenReturn(existing);

    userService().resetPassword("someone", "new-password");

    verify(userRepository).save(existing);
    assertThat(existing.getPassword()).startsWith("{bcrypt}");
    assertThat(passwordEncoder.matches("new-password", existing.getPassword())).isTrue();
    assertThat(existing.getTrack()).isEqualTo("developer");
  }

  @Test
  void hashesPlainTextPasswords() {
    var legacy = new WebGoatUser("legacy", "{noop}plain-text");
    var hashed = new WebGoatUser("hashed", passwordEncoder.encode("other"));
    when(userRepository.findAll()).thenReturn(List.of(legacy, hashed));

    userService().hashPlainTextPasswords();

    verify(userRepository).save(legacy);
    verify(userRepository, never()).save(hashed);
    assertThat(legacy.getPassword()).startsWith("{bcrypt}");
    assertThat(passwordEncoder.matches("plain-text", legacy.getPassword())).isTrue();
  }
}
