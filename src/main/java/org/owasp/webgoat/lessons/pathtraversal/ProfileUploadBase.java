/*
 * SPDX-FileCopyrightText: Copyright © 2020 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.pathtraversal;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.informationMessage;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import lombok.Getter;
import lombok.SneakyThrows;
import org.apache.commons.io.FilenameUtils;
import org.owasp.webgoat.container.CurrentUsername;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.FileCopyUtils;
import org.springframework.util.FileSystemUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

@Getter
public class ProfileUploadBase implements AssignmentEndpoint {

  private final String webGoatHomeDirectory;

  public ProfileUploadBase(String webGoatHomeDirectory) {
    this.webGoatHomeDirectory = webGoatHomeDirectory;
  }

  protected AttackResult execute(MultipartFile file, String fullName, String username) {
    if (file.isEmpty()) {
      return failed(this).feedback("path-traversal-profile-empty-file").build();
    }
    if (StringUtils.isEmpty(fullName)) {
      return failed(this).feedback("path-traversal-profile-empty-name").build();
    }

    File uploadDirectory = cleanupAndCreateDirectoryForUser(username);

    try {
      Path lessonDirectory = Path.of(this.webGoatHomeDirectory, "PathTraversal").toRealPath();
      Path userDirectory = uploadDirectory.toPath().toRealPath();
      Path uploadedFile = userDirectory.resolve(fullName).normalize();

      if (!isInsideLessonDirectory(uploadedFile, userDirectory, lessonDirectory)) {
        return failed(this)
            .attemptWasMade()
            .feedback("path-traversal-profile-outside-directory")
            .build();
      }

      Files.write(uploadedFile, file.getBytes());

      if (lessonDirectory.equals(uploadedFile.getParent())) {
        return success(this).build();
      }
      return informationMessage(this)
          .feedback("path-traversal-profile-updated")
          .feedbackArgs(displayPath(lessonDirectory, uploadedFile))
          .build();
    } catch (IOException | InvalidPathException e) {
      return failed(this).feedback("path-traversal-profile-write-failed").build();
    }
  }

  /**
   * The lesson is solved by writing one level above the user's upload directory, so writes are
   * allowed in the user's directory and directly in the lesson directory, and nowhere else.
   */
  private boolean isInsideLessonDirectory(
      Path uploadedFile, Path userDirectory, Path lessonDirectory) {
    if (Files.isSymbolicLink(uploadedFile)) {
      return false;
    }
    Path parent = uploadedFile.getParent();
    if (lessonDirectory.equals(parent)) {
      return true;
    }
    return userDirectory.equals(parent) && lessonDirectory.equals(userDirectory.getParent());
  }

  private String displayPath(Path lessonDirectory, Path uploadedFile) {
    return FilenameUtils.separatorsToUnix(
        lessonDirectory.getParent().relativize(uploadedFile).toString());
  }

  @SneakyThrows
  protected File cleanupAndCreateDirectoryForUser(String username) {
    var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    if (uploadDirectory.exists()) {
      FileSystemUtils.deleteRecursively(uploadDirectory);
    }
    Files.createDirectories(uploadDirectory.toPath());
    return uploadDirectory;
  }

  public ResponseEntity<?> getProfilePicture(@CurrentUsername String username) {
    return ResponseEntity.ok()
        .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
        .body(getProfilePictureAsBase64(username));
  }

  protected byte[] getProfilePictureAsBase64(String username) {
    var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    var profileDirectoryFiles = profilePictureDirectory.listFiles();

    if (profileDirectoryFiles != null && profileDirectoryFiles.length > 0) {
      return Arrays.stream(profileDirectoryFiles)
          .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
          .findFirst()
          .map(
              file -> {
                try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
                  return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
                } catch (IOException e) {
                  return defaultImage();
                }
              })
          .orElse(defaultImage());
    } else {
      return defaultImage();
    }
  }

  @SneakyThrows
  protected byte[] defaultImage() {
    var inputStream = getClass().getResourceAsStream("/lessons/pathtraversal/images/account.png");
    return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
  }
}
