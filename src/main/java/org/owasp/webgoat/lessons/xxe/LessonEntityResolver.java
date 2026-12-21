/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xxe;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import javax.xml.stream.XMLResolver;
import javax.xml.stream.XMLStreamException;
import org.apache.commons.exec.OS;

/**
 * Resolves the external entities of the XXE lesson. The lesson needs a working XXE, but only
 * against these targets:
 *
 * <ul>
 *   <li>the root of the filesystem, answered with a fixed listing instead of the real one
 *   <li>files in the user's own {@code XXE/<username>/} directory
 *   <li>the WebWolf landing page and the user's own WebWolf files, at the public WebWolf address or
 *       at the address WebWolf listens on (which the WebWolf Files page shows)
 * </ul>
 *
 * Every other {@code file:} or {@code http:} target is refused, so the parser can neither read
 * other files on the host nor reach other (internal) addresses.
 */
class LessonEntityResolver implements XMLResolver {

  static final String BLOCKED_MESSAGE = "xxe.entity.blocked";

  private static final int MAX_BYTES = 64 * 1024;
  private static final int TIMEOUT_MILLIS = 5_000;
  private static final Pattern SCHEME = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.-]+):");
  private static final Pattern WINDOWS_DRIVE = Pattern.compile("^/[a-zA-Z]:.*");
  private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");
  private static final String UNIX_ROOT_LISTING =
      String.join("\n", "bin", "boot", "dev", "etc", "home", "lib", "opt", "root", "tmp", "usr",
          "var");
  private static final String WINDOWS_ROOT_LISTING =
      String.join("\n", "PerfLogs", "Program Files", "Program Files (x86)", "ProgramData",
          "Users", "Windows");

  /** Thrown for a target the lesson does not allow; its message never contains user input. */
  static class BlockedEntityException extends XMLStreamException {
    BlockedEntityException() {
      super(BLOCKED_MESSAGE);
    }
  }

  private final Path sandbox;
  private final List<URI> webWolfUrls;
  private final String username;

  LessonEntityResolver(Path webGoatHomeDirectory, List<URI> webWolfUrls, String username) {
    this.sandbox =
        webGoatHomeDirectory.resolve("XXE").resolve(username).toAbsolutePath().normalize();
    this.webWolfUrls = List.copyOf(webWolfUrls);
    this.username = username;
  }

  @Override
  public Object resolveEntity(String publicID, String systemID, String baseURI, String namespace)
      throws XMLStreamException {
    if (systemID == null) {
      throw new BlockedEntityException();
    }
    var target = absolute(systemID.strip(), baseURI);
    var scheme = scheme(target);
    if ("file".equals(scheme)) {
      return new ByteArrayInputStream(readFile(target));
    }
    if ("http".equals(scheme) || "https".equals(scheme)) {
      return new ByteArrayInputStream(fetchFromWebWolf(target));
    }
    throw new BlockedEntityException();
  }

  private static String scheme(String systemId) {
    var matcher = SCHEME.matcher(systemId);
    return matcher.find() ? matcher.group(1).toLowerCase(Locale.ROOT) : null;
  }

  private static String absolute(String systemId, String baseURI) throws XMLStreamException {
    if (scheme(systemId) != null) {
      return systemId;
    }
    if (baseURI == null) {
      throw new BlockedEntityException();
    }
    try {
      return new URL(new URL(baseURI), systemId).toString();
    } catch (IOException | IllegalArgumentException e) {
      throw new BlockedEntityException();
    }
  }

  private byte[] readFile(String systemId) throws XMLStreamException {
    var path = localPath(systemId);
    if (path.getParent() == null) {
      return (OS.isFamilyWindows() ? WINDOWS_ROOT_LISTING : UNIX_ROOT_LISTING).getBytes(UTF_8);
    }
    try {
      var realSandbox = sandbox.toRealPath();
      // checked before touching the file, so a network path (Windows UNC) is never opened
      if (!path.startsWith(sandbox) && !path.startsWith(realSandbox)) {
        throw new BlockedEntityException();
      }
      var file = path.toRealPath();
      if (!file.startsWith(realSandbox) || !Files.isRegularFile(file)) {
        throw new BlockedEntityException();
      }
      try (InputStream in = Files.newInputStream(file)) {
        return in.readNBytes(MAX_BYTES);
      }
    } catch (IOException | SecurityException e) {
      throw new BlockedEntityException();
    }
  }

  /** The local path of a {@code file:} system id, also of the lenient forms parsers accept. */
  private static Path localPath(String systemId) throws XMLStreamException {
    var rest = systemId.substring("file:".length());
    if (rest.startsWith("//") && !rest.startsWith("///")) {
      var authorityEnd = rest.indexOf('/', 2);
      var authority = authorityEnd == -1 ? rest.substring(2) : rest.substring(2, authorityEnd);
      if (!authority.isEmpty() && !"localhost".equalsIgnoreCase(authority)) {
        throw new BlockedEntityException();
      }
      rest = authorityEnd == -1 ? "/" : rest.substring(authorityEnd);
    }
    try {
      rest = URLDecoder.decode(rest.replace("+", "%2B"), UTF_8);
      if (OS.isFamilyWindows()) {
        rest = rest.replaceFirst("^/+", "/");
        if (WINDOWS_DRIVE.matcher(rest).matches()) {
          rest = rest.substring(1);
        }
      }
      if (rest.isEmpty()) {
        throw new BlockedEntityException();
      }
      return Path.of(rest).toAbsolutePath().normalize();
    } catch (IllegalArgumentException e) {
      throw new BlockedEntityException();
    }
  }

  private byte[] fetchFromWebWolf(String systemId) throws XMLStreamException {
    var uri = webWolfUri(systemId);
    try {
      var connection = (HttpURLConnection) uri.toURL().openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setConnectTimeout(TIMEOUT_MILLIS);
      connection.setReadTimeout(TIMEOUT_MILLIS);
      try (InputStream in = connection.getInputStream()) {
        return in.readNBytes(MAX_BYTES);
      } finally {
        connection.disconnect();
      }
    } catch (IOException | IllegalArgumentException e) {
      throw new XMLStreamException("Unable to reach WebWolf");
    }
  }

  /** The WebWolf address of the system id, when it is one the lesson allows. */
  URI webWolfUri(String systemId) throws XMLStreamException {
    URI uri;
    try {
      // URL accepts the unescaped characters (spaces) that a file contents adds to the query; the
      // path is decoded first so an escaped "../" cannot pass the checks below
      var url = new URL(systemId);
      uri =
          new URI(
                  url.getProtocol(),
                  url.getUserInfo(),
                  url.getHost(),
                  url.getPort(),
                  URLDecoder.decode(url.getPath().replace("+", "%2B"), UTF_8),
                  url.getQuery(),
                  null)
              .normalize();
    } catch (IOException | URISyntaxException | IllegalArgumentException e) {
      throw new BlockedEntityException();
    }
    var path = uri.getPath() == null ? "" : uri.getPath();
    if (uri.getUserInfo() != null
        || path.contains("..")
        || path.contains("\\")
        || path.contains(";")
        || webWolfUrls.stream().noneMatch(webWolf -> allowed(uri, path, webWolf))) {
      throw new BlockedEntityException();
    }
    return uri;
  }

  private boolean allowed(URI uri, String path, URI webWolf) {
    var context = webWolf.getPath() == null ? "" : webWolf.getPath().replaceAll("/+$", "");
    var landing = context + "/landing";
    var files = context + "/files/" + username + "/";
    return webWolf.getScheme().equalsIgnoreCase(uri.getScheme())
        && sameHost(uri.getHost(), webWolf.getHost())
        && port(uri) == port(webWolf)
        && (path.equals(landing) || path.startsWith(landing + "/") || path.startsWith(files));
  }

  private static boolean sameHost(String host, String webWolfHost) {
    if (host == null || webWolfHost == null) {
      return false;
    }
    var a = host.toLowerCase(Locale.ROOT);
    var b = webWolfHost.toLowerCase(Locale.ROOT);
    return a.equals(b) || (LOOPBACK_HOSTS.contains(a) && LOOPBACK_HOSTS.contains(b));
  }

  private static int port(URI uri) {
    if (uri.getPort() != -1) {
      return uri.getPort();
    }
    return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
  }
}
