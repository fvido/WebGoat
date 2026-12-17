/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Creates the platform admin once from the operator-supplied {@code webgoat.admin.password}
 * (environment variable {@code WEBGOAT_ADMIN_PASSWORD}). Without it, no admin is created.
 *
 * <p>An existing admin keeps its password across restarts. Accounts that older versions seeded
 * with the public default password are taken out of use.
 */
@Component
@Slf4j
public class DefaultUserInitializer implements ApplicationRunner {

  static final String ADMIN_USERNAME = "webgoat-admin";
  static final String LEGACY_DEMO_USERNAME = "webgoat-user";
  static final String LEGACY_DEFAULT_PASSWORD = "webgoat";

  /** Names that sign-up refuses, so a learner never takes over the admin or the old demo user. */
  static final Set<String> RESERVED_USERNAMES = Set.of(ADMIN_USERNAME, LEGACY_DEMO_USERNAME);

  private static final SecureRandom RANDOM = new SecureRandom();

  private final UserRepository userRepository;
  private final String adminPassword;

  public DefaultUserInitializer(
      UserRepository userRepository, @Value("${webgoat.admin.password:}") String adminPassword) {
    this.userRepository = userRepository;
    this.adminPassword = adminPassword;
  }

  @Override
  public void run(ApplicationArguments args) {
    if (StringUtils.hasText(adminPassword) && LEGACY_DEFAULT_PASSWORD.equals(adminPassword)) {
      throw new IllegalStateException(
          "webgoat.admin.password must not be the public default password");
    }
    initializeAdmin();
    lockLegacyDemoUser();
  }

  private void initializeAdmin() {
    var existing = userRepository.findByUsername(ADMIN_USERNAME);
    if (existing != null && !hasLegacyPassword(existing)) {
      return;
    }
    if (!StringUtils.hasText(adminPassword)) {
      if (existing != null) {
        userRepository.delete(existing);
        log.warn("Removed admin account '{}' that had the public default password.", ADMIN_USERNAME);
      }
      log.info("No admin account created: set WEBGOAT_ADMIN_PASSWORD to create '{}'.", ADMIN_USERNAME);
      return;
    }
    var admin = new WebGoatUser(ADMIN_USERNAME, adminPassword, WebGoatUser.ROLE_ADMIN);
    if (existing != null) {
      admin.setTrack(existing.getTrack());
      admin.setTrackChosen(existing.isTrackChosen());
    }
    userRepository.save(admin);
    log.info("Set the password of admin account '{}' from WEBGOAT_ADMIN_PASSWORD.", ADMIN_USERNAME);
  }

  private void lockLegacyDemoUser() {
    var demoUser = userRepository.findByUsername(LEGACY_DEMO_USERNAME);
    if (demoUser != null && hasLegacyPassword(demoUser)) {
      var locked = new WebGoatUser(LEGACY_DEMO_USERNAME, randomPassword(), demoUser.getRole());
      locked.setTrack(demoUser.getTrack());
      locked.setTrackChosen(demoUser.isTrackChosen());
      userRepository.save(locked);
      log.warn("Locked account '{}' that had the public default password.", LEGACY_DEMO_USERNAME);
    }
  }

  private static boolean hasLegacyPassword(WebGoatUser user) {
    return LEGACY_DEFAULT_PASSWORD.equals(user.getPassword());
  }

  private static String randomPassword() {
    var bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
