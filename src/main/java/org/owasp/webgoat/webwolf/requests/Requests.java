/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.webwolf.requests;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.actuate.web.exchanges.HttpExchange;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * Controller for fetching all the HTTP requests from WebGoat to WebWolf for a specific user.
 */
@Controller
@RequiredArgsConstructor
@Slf4j
@RequestMapping(value = "/requests")
public class Requests {

  private final WebWolfTraceRepository traceRepository;
  private final ObjectMapper objectMapper;

  @AllArgsConstructor
  @Getter
  static class Tracert {
    private final Instant date;
    private final String path;
    private final String json;
  }

  @GetMapping
  public ModelAndView get(Authentication authentication) {
    var model = new ModelAndView("requests");
    String username = (null != authentication) ? authentication.getName() : null;
    var traces =
        traceRepository.findAll().stream()
            .filter(t -> allowedTrace(t, username))
            .map(t -> new Tracert(t.getTimestamp(), path(t), toJsonString(t)))
            .toList();
    model.addObject("traces", traces);

    return model;
  }

  /* do not show the traces of one user to other users in a classroom setup */
  private boolean allowedTrace(HttpExchange t, String username) {
    return owner(t).map(owner -> owner.equals(username)).orElse(true);
  }

  /**
   * The user a trace belongs to: the logged-in WebWolf user who made the request, the user in
   * {@code /files/<user>/...} or the user whose reversed name is the {@code uniqueCode}. Requests
   * without any of these, like the callbacks WebGoat makes in a lesson, have no owner.
   */
  private Optional<String> owner(HttpExchange t) {
    if (t.getPrincipal() != null && t.getPrincipal().getName() != null) {
      return Optional.of(t.getPrincipal().getName());
    }
    URI uri = t.getRequest().getUri();
    return fileOwner(uri.getPath()).or(() -> uniqueCode(uri).map(StringUtils::reverse));
  }

  private Optional<String> fileOwner(String path) {
    if (path == null) {
      return Optional.empty();
    }
    List<String> segments = Arrays.asList(path.split("/"));
    int files = segments.indexOf("files");
    if (files >= 0 && files + 1 < segments.size()) {
      return Optional.of(segments.get(files + 1));
    }
    return Optional.empty();
  }

  private Optional<String> uniqueCode(URI uri) {
    List<String> codes =
        UriComponentsBuilder.fromUri(uri).build().getQueryParams().get("uniqueCode");
    if (codes == null) {
      return Optional.empty();
    }
    return codes.stream()
        .map(code -> code == null ? "" : UriUtils.decode(code, StandardCharsets.UTF_8))
        .findFirst();
  }

  private String path(HttpExchange t) {
    return t.getRequest().getUri().getPath();
  }

  private String toJsonString(HttpExchange t) {
    try {
      return objectMapper.writeValueAsString(t);
    } catch (JsonProcessingException e) {
      log.error("Unable to create json", e);
    }
    return "No request(s) found";
  }
}
