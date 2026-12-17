/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.webwolf.requests;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.web.exchanges.HttpExchange;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

class RequestsTest {

  private static final String SESSION = "WEBWOLFSESSION=0123456789ABCDEF";

  private final ObjectMapper objectMapper = JsonMapper.builder().findAndAddModules().build();
  private WebWolfTraceRepository repository;
  private Requests requests;

  @BeforeEach
  void setUp() {
    repository = new WebWolfTraceRepository();
    requests = new Requests(repository, objectMapper);
  }

  @Test
  @DisplayName("A user does not see the requests of a logged-in user, nor their session cookie")
  void requestsOfLoggedInUserAreHiddenFromOthers() {
    repository.add(
        exchange(
            "http://localhost:9090/WebWolf/jwt",
            "alice",
            Map.of("Cookie", List.of(SESSION)),
            Map.of("Set-Cookie", List.of(SESSION + "; Path=/WebWolf; HttpOnly"))));

    assertThat(paths("mallory")).isEmpty();
    assertThat(paths("a")).isEmpty();
    assertThat(paths("alice")).containsExactly("/WebWolf/jwt");
    assertThat(json("alice")).noneMatch(json -> json.contains("0123456789ABCDEF"));
  }

  @Test
  @DisplayName("Files and unique codes of a user are only shown to that user, even to one letter")
  void filesAndUniqueCodesOnlyForTheirOwner() {
    repository.add(exchange("http://localhost:9090/WebWolf/files/alice/blind.dtd", null));
    repository.add(exchange("http://localhost:9090/WebWolf/landing?uniqueCode=ecila", null));

    assertThat(paths("a")).isEmpty();
    assertThat(paths("mallory")).isEmpty();
    assertThat(paths("alice"))
        .containsExactly("/WebWolf/files/alice/blind.dtd", "/WebWolf/landing");
  }

  @Test
  @DisplayName("Requests without an owner, like lesson callbacks from WebGoat, stay visible")
  void requestsWithoutOwnerStayVisible() {
    repository.add(exchange("http://localhost:9090/WebWolf/landing?text=secret", null));
    repository.add(
        exchange("http://localhost:9090/WebWolf/PasswordReset/reset/reset-password/1234", null));

    assertThat(paths("alice")).hasSize(2);
    assertThat(paths("mallory")).hasSize(2);
  }

  private List<String> paths(String username) {
    return traces(username).stream().map(Requests.Tracert::getPath).toList();
  }

  private List<String> json(String username) {
    return traces(username).stream().map(Requests.Tracert::getJson).toList();
  }

  @SuppressWarnings("unchecked")
  private List<Requests.Tracert> traces(String username) {
    var authentication = new UsernamePasswordAuthenticationToken(username, "", List.of());
    return (List<Requests.Tracert>) requests.get(authentication).getModel().get("traces");
  }

  private static HttpExchange exchange(String uri, String principal) {
    return exchange(uri, principal, Map.of(), Map.of());
  }

  private static HttpExchange exchange(
      String uri,
      String principal,
      Map<String, List<String>> requestHeaders,
      Map<String, List<String>> responseHeaders) {
    return new HttpExchange(
        Instant.now(),
        new HttpExchange.Request(URI.create(uri), null, "GET", requestHeaders),
        new HttpExchange.Response(200, responseHeaders),
        principal == null ? null : new HttpExchange.Principal(principal),
        null,
        Duration.ofMillis(1));
  }
}
