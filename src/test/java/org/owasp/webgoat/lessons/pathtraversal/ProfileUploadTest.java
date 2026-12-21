/*
 * SPDX-FileCopyrightText: Copyright © 2020 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.pathtraversal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.hamcrest.CoreMatchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

@WithWebGoatUser
class ProfileUploadTest extends LessonTest {

  @Value("${webgoat.server.directory}")
  private String serverDirectory;

  @BeforeEach
  void setup() {
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).build();
  }

  private ResultActions upload(String fullName) throws Exception {
    var profilePicture =
        new MockMultipartFile(
            "uploadedFile", "../picture.jpg", "text/plain", "an image".getBytes());
    return mockMvc.perform(
        MockMvcRequestBuilders.multipart("/PathTraversal/profile-upload")
            .file(profilePicture)
            .param("fullName", fullName));
  }

  @Test
  void solve() throws Exception {
    upload("../John Doe")
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.assignment", CoreMatchers.equalTo("ProfileUpload")))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(true)));

    assertThat(Path.of(serverDirectory, "PathTraversal", "John Doe")).exists();
  }

  @Test
  void attemptWithWrongDirectory() throws Exception {
    upload("../../" + "test")
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.assignment", CoreMatchers.equalTo("ProfileUpload")))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("Nice try")))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
  }

  @Test
  void shouldNotWriteOutsideLessonDirectory() throws Exception {
    var name = "outside-" + UUID.randomUUID();
    for (var fullName :
        new String[] {"../../" + name, "../../../" + name, "..//../" + name, "../test/../../" + name}) {
      upload(fullName)
          .andExpect(status().is(200))
          .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("Nice try")))
          .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
    }

    var home = Path.of(serverDirectory).toAbsolutePath().normalize();
    assertThat(home.resolve(name)).doesNotExist();
    assertThat(home.getParent().resolve(name)).doesNotExist();
  }

  @Test
  void shouldNotWriteToAbsolutePath(@TempDir Path directory) throws Exception {
    var target = directory.resolve("absolute.txt");

    upload(target.toAbsolutePath().toString())
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("Nice try")))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));

    assertThat(target).doesNotExist();
  }

  @Test
  void shouldNotWriteIntoOtherUsersDirectory() throws Exception {
    var otherUser = Path.of(serverDirectory, "PathTraversal", "other-" + UUID.randomUUID());
    Files.createDirectories(otherUser);

    upload("../" + otherUser.getFileName() + "/picture.jpg")
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("Nice try")))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));

    assertThat(otherUser.resolve("picture.jpg")).doesNotExist();
  }

  @Test
  void shouldNotOverrideExistingDirectory() throws Exception {
    upload("../test")
        .andExpect(status().is(200))
        .andExpect(jsonPath("$.feedback", CoreMatchers.containsString("could not be saved")))
        .andExpect(jsonPath("$.output").doesNotExist())
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
  }

  @Test
  void normalUpdate() throws Exception {
    var home = Path.of(serverDirectory).toRealPath().toString();

    upload("John Doe")
        .andExpect(status().is(200))
        .andExpect(
            jsonPath("$.feedback", CoreMatchers.containsString("PathTraversal\\/test\\/John Doe")))
        .andExpect(jsonPath("$.feedback", CoreMatchers.not(CoreMatchers.containsString(home))))
        .andExpect(jsonPath("$.lessonCompleted", CoreMatchers.is(false)));
  }
}
