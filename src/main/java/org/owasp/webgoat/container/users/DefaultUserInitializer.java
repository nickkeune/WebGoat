/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import java.security.SecureRandom;
import java.util.Base64;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Seeds default accounts on first startup so that the platform is immediately usable without
 * manual database intervention.
 *
 * <p>The admin password comes from {@code webgoat.admin.password} (environment variable {@code
 * WEBGOAT_ADMIN_PASSWORD}). Without it, a random password is generated and logged once. An existing
 * admin's password is never changed, so a restart keeps whatever password the admin has.
 */
@Component
@Slf4j
public class DefaultUserInitializer implements ApplicationRunner {

  static final String ADMIN_USERNAME = "webgoat-admin";
  private static final String DEFAULT_USER_USERNAME = "webgoat-user";
  private static final String DEFAULT_USER_PASSWORD = "webgoat";
  private static final int GENERATED_PASSWORD_BYTES = 18;
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  private final UserRepository userRepository;
  private final UserService userService;
  private final String configuredAdminPassword;

  public DefaultUserInitializer(
      UserRepository userRepository,
      UserService userService,
      @Value("${webgoat.admin.password:}") String configuredAdminPassword) {
    this.userRepository = userRepository;
    this.userService = userService;
    this.configuredAdminPassword = configuredAdminPassword;
  }

  @Override
  public void run(ApplicationArguments args) {
    seedAdmin();
    seedDefaultUser();
  }

  private void seedAdmin() {
    var existing =
        userRepository.existsByUsername(ADMIN_USERNAME)
            ? userRepository.findByUsername(ADMIN_USERNAME)
            : null;
    if (existing != null) {
      if (!WebGoatUser.ROLE_ADMIN.equals(existing.getRole())) {
        var admin = new WebGoatUser(ADMIN_USERNAME, existing.getPassword(), WebGoatUser.ROLE_ADMIN);
        admin.setTrack(existing.getTrack());
        admin.setTrackChosen(existing.isTrackChosen());
        userRepository.save(admin);
        log.info("Restored role {} for '{}'.", WebGoatUser.ROLE_ADMIN, ADMIN_USERNAME);
      }
      return;
    }

    if (StringUtils.hasText(configuredAdminPassword)) {
      userRepository.save(
          new WebGoatUser(ADMIN_USERNAME, configuredAdminPassword, WebGoatUser.ROLE_ADMIN));
      log.info(
          "Created admin account '{}' with the password from WEBGOAT_ADMIN_PASSWORD.",
          ADMIN_USERNAME);
    } else {
      var password = generatePassword();
      userRepository.save(new WebGoatUser(ADMIN_USERNAME, password, WebGoatUser.ROLE_ADMIN));
      log.warn(
          "Created admin account '{}' with generated password: {} (shown only once; set"
              + " WEBGOAT_ADMIN_PASSWORD before the first start to choose it)",
          ADMIN_USERNAME,
          password);
    }
  }

  private void seedDefaultUser() {
    if (!userRepository.existsByUsername(DEFAULT_USER_USERNAME)) {
      // Use UserService here because it properly provisions lessons and progress trackers
      // for a normal user, which is required for them to actually play the game.
      userService.addUser(DEFAULT_USER_USERNAME, DEFAULT_USER_PASSWORD);
      log.info(
          "Created default regular user account '{}' and provisioned lessons.",
          DEFAULT_USER_USERNAME);
    } else {
      log.info(
          "Default regular user account '{}' already exists. Skipping initialization.",
          DEFAULT_USER_USERNAME);
    }
  }

  private static String generatePassword() {
    var bytes = new byte[GENERATED_PASSWORD_BYTES];
    SECURE_RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
