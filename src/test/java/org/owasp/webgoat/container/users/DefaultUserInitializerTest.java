/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class DefaultUserInitializerTest {

  @Mock private UserRepository userRepository;

  @Test
  @DisplayName("without a configured password no account is created")
  void noAdminWithoutPassword() {
    new DefaultUserInitializer(userRepository, "").run(null);

    verify(userRepository, never()).save(any());
  }

  @Test
  @DisplayName("the admin is created once with the configured password")
  void createsAdminFromConfiguredPassword() {
    new DefaultUserInitializer(userRepository, "s3cret-from-env").run(null);

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getUsername()).isEqualTo("webgoat-admin");
    assertThat(saved.getValue().getPassword()).isEqualTo("s3cret-from-env");
    assertThat(saved.getValue().getRole()).isEqualTo(WebGoatUser.ROLE_ADMIN);
  }

  @Test
  @DisplayName("a restart keeps the password an operator set for the admin")
  void keepsChangedAdminPassword() {
    var admin = new WebGoatUser("webgoat-admin", "changed", WebGoatUser.ROLE_ADMIN);
    when(userRepository.findByUsername("webgoat-admin")).thenReturn(admin);

    new DefaultUserInitializer(userRepository, "s3cret-from-env").run(null);

    verify(userRepository, never()).save(any());
    verify(userRepository, never()).delete(any());
  }

  @Test
  @DisplayName("an admin with the old default password gets the configured one and keeps its path")
  void replacesDefaultAdminPassword() {
    var admin = new WebGoatUser("webgoat-admin", "webgoat", WebGoatUser.ROLE_ADMIN);
    admin.setTrack("developer");
    admin.setTrackChosen(true);
    when(userRepository.findByUsername("webgoat-admin")).thenReturn(admin);

    new DefaultUserInitializer(userRepository, "s3cret-from-env").run(null);

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getPassword()).isEqualTo("s3cret-from-env");
    assertThat(saved.getValue().getRole()).isEqualTo(WebGoatUser.ROLE_ADMIN);
    assertThat(saved.getValue().getTrack()).isEqualTo("developer");
    assertThat(saved.getValue().isTrackChosen()).isTrue();
  }

  @Test
  @DisplayName("without a configured password an admin with the old default password is removed")
  void removesDefaultAdminWithoutPassword() {
    var admin = new WebGoatUser("webgoat-admin", "webgoat", WebGoatUser.ROLE_ADMIN);
    when(userRepository.findByUsername("webgoat-admin")).thenReturn(admin);

    new DefaultUserInitializer(userRepository, "").run(null);

    verify(userRepository).delete(admin);
    verify(userRepository, never()).save(any());
  }

  @Test
  @DisplayName("the old demo user can no longer log in with the default password")
  void locksDemoUser() {
    var demoUser = new WebGoatUser("webgoat-user", "webgoat");
    when(userRepository.findByUsername("webgoat-admin")).thenReturn(null);
    when(userRepository.findByUsername("webgoat-user")).thenReturn(demoUser);

    new DefaultUserInitializer(userRepository, "").run(null);

    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    assertThat(saved.getValue().getUsername()).isEqualTo("webgoat-user");
    assertThat(saved.getValue().getPassword()).isNotEqualTo("webgoat").hasSizeGreaterThan(20);
    assertThat(saved.getValue().getRole()).isEqualTo(WebGoatUser.ROLE_USER);
  }

  @Test
  @DisplayName("the old default password is refused as the admin password")
  void refusesDefaultAsConfiguredPassword() {
    var initializer = new DefaultUserInitializer(userRepository, "webgoat");

    assertThatThrownBy(() -> initializer.run(null)).isInstanceOf(IllegalStateException.class);
    verify(userRepository, never()).save(any());
  }
}
