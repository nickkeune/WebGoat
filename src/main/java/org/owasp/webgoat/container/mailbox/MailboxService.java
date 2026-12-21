/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.mailbox;

import java.time.LocalDateTime;
import lombok.RequiredArgsConstructor;
import org.owasp.webgoat.container.events.ShellEvent;
import org.owasp.webgoat.container.events.ShellEvents;
import org.springframework.stereotype.Service;

/**
 * Delivers lesson mail to a user's WebGoat mailbox. Lessons call this bean directly; there is no
 * HTTP endpoint for sending mail, so nobody outside WebGoat can put mail in a mailbox.
 */
@Service
@RequiredArgsConstructor
public class MailboxService {

  private final MailboxRepository mailboxRepository;
  private final ShellEvents shellEvents;

  public void deliver(String recipient, String sender, String title, String contents) {
    Email email =
        Email.builder()
            .recipient(recipient)
            .sender(sender)
            .title(title)
            .contents(contents)
            .time(LocalDateTime.now())
            .build();
    mailboxRepository.save(email);
    shellEvents.publish(recipient, ShellEvent.MAIL);
  }
}
