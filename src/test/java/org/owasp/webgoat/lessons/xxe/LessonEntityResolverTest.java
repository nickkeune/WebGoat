/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xxe;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LessonEntityResolverTest {

  @TempDir Path home;
  private LessonEntityResolver resolver;
  private Path secret;

  @BeforeEach
  void setup() throws Exception {
    var sandbox = Files.createDirectories(home.resolve("XXE").resolve("alice"));
    secret = Files.writeString(sandbox.resolve("secret.txt"), "alice secret");
    Files.createDirectories(home.resolve("XXE").resolve("bob"));
    Files.writeString(home.resolve("XXE").resolve("bob").resolve("secret.txt"), "bob secret");
    Files.writeString(home.resolve("config.properties"), "password=[REDACTED]");
    resolver =
        new LessonEntityResolver(
            home,
            List.of(
                URI.create("https://webwolf.example.com/WebWolf"),
                URI.create("http://127.0.0.1:9090/WebWolf")),
            "alice");
  }

  private String resolve(String systemId) throws Exception {
    try (var in = (InputStream) resolver.resolveEntity(null, systemId, null, null)) {
      return new String(in.readAllBytes(), UTF_8);
    }
  }

  @Test
  @DisplayName("a file in the XXE directory of the user is read")
  void ownSandboxFile() throws Exception {
    assertThat(resolve(secret.toUri().toString())).isEqualTo("alice secret");
    assertThat(resolve("file:" + secret)).isEqualTo("alice secret");
  }

  @Test
  @DisplayName("the root of the filesystem gives a fixed listing")
  void rootListing() throws Exception {
    assertThat(resolve("file:///")).containsAnyOf("etc", "Windows");
  }

  @Test
  @DisplayName("files outside the XXE directory of the user are refused")
  void otherFiles() {
    var bob = home.resolve("XXE").resolve("bob").resolve("secret.txt");
    var traversal = home.resolve("XXE").resolve("alice").resolve("..").resolve("bob");
    for (var systemId :
        new String[] {
          bob.toUri().toString(),
          "file:" + traversal.resolve("secret.txt"),
          home.resolve("config.properties").toUri().toString(),
          home.resolve("XXE").resolve("alice").toUri().toString(),
          "file:///etc/passwd",
          "file://remote-host/share/file.txt",
          "file:////remote-host/share/file.txt",
          "file:\\\\remote-host\\share\\file.txt",
          "jar:file:///tmp/a.jar!/x",
          "ftp://127.0.0.1/x",
          "relative.dtd"
        }) {
      assertThatThrownBy(() -> resolve(systemId))
          .as(systemId)
          .isInstanceOf(LessonEntityResolver.BlockedEntityException.class);
    }
  }

  @Test
  @DisplayName("a symbolic link out of the XXE directory of the user is refused")
  void symbolicLink() throws Exception {
    var link = home.resolve("XXE").resolve("alice").resolve("link.txt");
    try {
      Files.createSymbolicLink(link, home.resolve("config.properties"));
    } catch (UnsupportedOperationException | java.io.IOException e) {
      return; // Windows without the right to create links
    }
    assertThatThrownBy(() -> resolve(link.toUri().toString()))
        .isInstanceOf(LessonEntityResolver.BlockedEntityException.class);
  }

  @Test
  @DisplayName("HTTP addresses other than WebWolf are refused before any connection")
  void otherAddresses() {
    for (var systemId :
        new String[] {
          "http://169.254.169.254/latest/meta-data/",
          "http://127.0.0.1:8080/WebGoat/actuator",
          "http://127.0.0.1:9090/WebWolf/requests",
          "http://127.0.0.1:9090/WebWolf/files/bob/test.dtd",
          "http://127.0.0.1:9090/WebWolf/files/alice/../bob/test.dtd",
          "http://127.0.0.1:9090/WebWolf/files/alice/%2e%2e/bob/test.dtd",
          "http://user@127.0.0.1:9090/WebWolf/landing",
          "https://127.0.0.1:9090/WebWolf/landing",
          "http://127.0.0.1.attacker.example:9090/WebWolf/landing",
          "http://webwolf.example.com/WebWolf/landing",
          "https://webwolf.example.com:9090/WebWolf/landing",
          "https://webwolf.example.com/WebWolf/files/bob/test.dtd"
        }) {
      assertThatThrownBy(() -> resolve(systemId))
          .as(systemId)
          .isInstanceOf(LessonEntityResolver.BlockedEntityException.class);
    }
  }

  @Test
  @DisplayName("both the public and the listener address of WebWolf are accepted")
  void bothWebWolfAddresses() throws Exception {
    for (var systemId :
        new String[] {
          "https://webwolf.example.com/WebWolf/files/alice/test.dtd",
          "http://127.0.0.1:9090/WebWolf/files/alice/test.dtd",
          "http://localhost:9090/WebWolf/landing?text=secret"
        }) {
      assertThat(resolver.webWolfUri(systemId)).as(systemId).isNotNull();
    }
  }
}
