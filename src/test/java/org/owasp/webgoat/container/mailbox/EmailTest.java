/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.mailbox;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class EmailTest {

  @Test
  void safeContentsRemovesScript() {
    Email email =
        Email.builder()
            .contents(
                "<img src=x onerror=alert(1)><script>alert(2)</script>"
                    + "<a href='javascript:alert(3)' onclick='alert(4)'>x</a>")
            .build();

    assertThat(email.getSafeContents())
        .doesNotContain("<img", "onerror", "<script", "javascript:", "onclick");
  }

  @Test
  void safeContentsKeepsLinksAndLineBreaks() {
    Email email =
        Email.builder()
            .contents(
                "Hi, use this <a target='_blank' href='http://localhost/reset/1'>link</a>.\n\nBye")
            .build();

    assertThat(email.getSafeContents())
        .contains("href=\"http://localhost/reset/1\"", "target=\"_blank\"", ">link</a>.\n\nBye");
  }

  @Test
  void safeContentsOfEmptyMailIsEmpty() {
    assertThat(new Email().getSafeContents()).isEmpty();
  }
}
