/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.pathtraversal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.hamcrest.CoreMatchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

@WithWebGoatUser
class ProfileZipSlipTest extends LessonTest {

  private static final String TRAVERSAL = "../".repeat(30);

  @Value("${webgoat.server.directory}")
  private String webGoatServerDirectory;

  private final Path outsideFile =
      Path.of(
              System.getProperty("java.io.tmpdir"),
              "zip-slip-outside-" + ProcessHandle.current().pid() + ".txt")
          .toAbsolutePath();

  @AfterEach
  void removeOutsideFile() throws IOException {
    Files.deleteIfExists(outsideFile);
  }

  private Path profileDirectory() {
    return Path.of(webGoatServerDirectory, "PathTraversal", "test").toAbsolutePath().normalize();
  }

  private static String withoutRoot(Path path) {
    return path.subpath(0, path.getNameCount()).toString().replace('\\', '/');
  }

  private static byte[] zip(String... entryNames) throws IOException {
    var bytes = new ByteArrayOutputStream();
    try (var zip = new ZipOutputStream(bytes)) {
      zip.putNextEntry(new ZipEntry("folder/"));
      zip.closeEntry();
      for (var entryName : entryNames) {
        zip.putNextEntry(new ZipEntry(entryName));
        zip.write("an image".getBytes(StandardCharsets.UTF_8));
      }
    }
    return bytes.toByteArray();
  }

  private ResultActions upload(String fileName, byte[] content) throws Exception {
    return mockMvc
        .perform(
            MockMvcRequestBuilders.multipart("/PathTraversal/zip-slip")
                .file(
                    new MockMultipartFile(
                        "uploadedFileZipSlip", fileName, "application/zip", content)))
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.assignment", CoreMatchers.equalTo("ProfileZipSlip")));
  }

  @Test
  void solveByTraversingToOwnProfileDirectory() throws Exception {
    var entry = TRAVERSAL + withoutRoot(profileDirectory().resolve("test.jpg"));

    upload("profile.zip", zip(entry))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(true)));
  }

  @Test
  void normalZipDoesNotSolve() throws Exception {
    upload("profile.zip", zip("test.jpg"))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
  }

  @Test
  void entryOutsideAllowedDirectoriesIsRejected() throws Exception {
    var entry = TRAVERSAL + withoutRoot(outsideFile);

    upload("profile.zip", zip(entry))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("points outside")));
    assertThat(outsideFile).doesNotExist();
  }

  @Test
  void archiveWithEntryOutsideAllowedDirectoriesWritesNothing() throws Exception {
    var profileImage = profileDirectory().resolve("test.jpg");
    var profileEntry = TRAVERSAL + withoutRoot(profileImage);
    var outsideEntry = TRAVERSAL + withoutRoot(outsideFile);

    upload("profile.zip", zip(profileEntry, outsideEntry))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("points outside")));
    assertThat(profileImage).doesNotExist();
    assertThat(outsideFile).doesNotExist();
  }

  @Test
  void entryInAnotherUsersProfileDirectoryIsRejected() throws Exception {
    var otherUserDirectory = profileDirectory().resolveSibling("other-user");
    var entry = TRAVERSAL + withoutRoot(otherUserDirectory.resolve("other-user.jpg"));

    upload("profile.zip", zip(entry))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("points outside")));
    assertThat(otherUserDirectory.resolve("other-user.jpg")).doesNotExist();
  }

  @Test
  void uploadedFileNameIsNotUsedAsPath() throws Exception {
    var fileName = TRAVERSAL + withoutRoot(outsideFile) + ".zip";

    upload(fileName, zip("test.jpg"))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
    assertThat(Path.of(outsideFile + ".zip")).doesNotExist();
  }
}
