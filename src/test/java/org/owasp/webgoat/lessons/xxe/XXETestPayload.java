/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xxe;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

final class XXETestPayload {

  static final String ROOT_LISTING =
      """
      <?xml version="1.0" standalone="yes" ?>
      <!DOCTYPE user [<!ENTITY root SYSTEM "file:///">]>
      <comment><text>&root;</text></comment>
      """;

  private XXETestPayload() {}

  /** A comment that includes a file outside the XXE directory of the user. */
  static String readFileOutsideSandbox(Path directory) throws IOException {
    Path target = Files.writeString(directory.resolve("xxe.txt"), "etc Windows outside-sandbox");

    return """
        <?xml version="1.0" standalone="yes" ?>
        <!DOCTYPE user [<!ENTITY root SYSTEM "%s">]>
        <comment><text>&root;</text></comment>
        """
        .formatted(target.toUri());
  }
}
