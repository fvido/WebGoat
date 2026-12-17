/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.webwolf.requests;

import static org.owasp.webgoat.webwolf.requests.WebWolfTraceRepository.Exclusion.contains;
import static org.owasp.webgoat.webwolf.requests.WebWolfTraceRepository.Exclusion.endsWith;

import com.google.common.collect.EvictingQueue;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.boot.actuate.web.exchanges.HttpExchange;
import org.springframework.boot.actuate.web.exchanges.HttpExchangeRepository;

/**
 * Keep track of all the incoming requests, we are only keeping track of request originating from
 * WebGoat.
 */
public class WebWolfTraceRepository implements HttpExchangeRepository {
  private enum MatchingMode {
    CONTAINS,
    ENDS_WITH,
    EQUALS;
  }

  record Exclusion(String path, MatchingMode mode) {
    public boolean matches(String path) {
      return switch (mode) {
        case CONTAINS -> path.contains(this.path);
        case ENDS_WITH -> path.endsWith(this.path);
        case EQUALS -> path.equals(this.path);
      };
    }

    public static Exclusion contains(String exclusionPattern) {
      return new Exclusion(exclusionPattern, MatchingMode.CONTAINS);
    }

    public static Exclusion endsWith(String exclusionPattern) {
      return new Exclusion(exclusionPattern, MatchingMode.ENDS_WITH);
    }
  }

  /** Never stored, as a trace without an owner is shown to every user. */
  private static final Set<String> CREDENTIAL_HEADERS =
      Set.of("cookie", "set-cookie", "authorization", "proxy-authorization");

  private final EvictingQueue<HttpExchange> traces = EvictingQueue.create(10000);
  private final List<Exclusion> exclusionList =
      List.of(
          contains("/tmpdir"),
          contains("/home"),
          endsWith("/files"),
          contains("/images/"),
          contains("/js/"),
          contains("/webjars/"),
          contains("/requests"),
          contains("/css/"),
          contains("/mail"));

  @Override
  public List<HttpExchange> findAll() {
    return new ArrayList<>(traces);
  }

  private boolean isInExclusionList(String path) {
    return exclusionList.stream().anyMatch(e -> e.matches(path));
  }

  @Override
  public void add(HttpExchange httpTrace) {
    var path = httpTrace.getRequest().getUri().getPath();
    if (!isInExclusionList(path)) {
      traces.add(withoutCredentials(httpTrace));
    }
  }

  private static HttpExchange withoutCredentials(HttpExchange exchange) {
    var request = exchange.getRequest();
    var response = exchange.getResponse();
    return new HttpExchange(
        exchange.getTimestamp(),
        new HttpExchange.Request(
            request.getUri(),
            request.getRemoteAddress(),
            request.getMethod(),
            withoutCredentials(request.getHeaders())),
        response == null
            ? null
            : new HttpExchange.Response(
                response.getStatus(), withoutCredentials(response.getHeaders())),
        exchange.getPrincipal(),
        exchange.getSession(),
        exchange.getTimeTaken());
  }

  private static Map<String, List<String>> withoutCredentials(Map<String, List<String>> headers) {
    if (headers == null) {
      return Map.of();
    }
    return headers.entrySet().stream()
        .filter(header -> !CREDENTIAL_HEADERS.contains(header.getKey().toLowerCase(Locale.ROOT)))
        .collect(
            Collectors.toMap(
                Map.Entry::getKey, Map.Entry::getValue, (a, b) -> a, LinkedHashMap::new));
  }
}
