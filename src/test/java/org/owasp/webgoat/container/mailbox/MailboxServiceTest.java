/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.mailbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.webgoat.container.events.ShellEvent;
import org.owasp.webgoat.container.events.ShellEvents;

@ExtendWith(MockitoExtension.class)
class MailboxServiceTest {

  @Mock private MailboxRepository mailboxRepository;
  @Mock private ShellEvents shellEvents;
  @InjectMocks private MailboxService mailboxService;

  @Test
  void deliverStoresNewMailAndNotifiesRecipient() {
    mailboxService.deliver("tom", "webgoat@owasp.org", "Hi", "Hello");

    ArgumentCaptor<Email> saved = ArgumentCaptor.forClass(Email.class);
    verify(mailboxRepository).save(saved.capture());
    Email email = saved.getValue();
    assertThat(email.getId()).isNull();
    assertThat(email.getRecipient()).isEqualTo("tom");
    assertThat(email.getSender()).isEqualTo("webgoat@owasp.org");
    assertThat(email.getTitle()).isEqualTo("Hi");
    assertThat(email.getContents()).isEqualTo("Hello");
    assertThat(email.getTimestamp()).isNotNull();
    assertThat(email.isRead()).isFalse();
    verify(shellEvents).publish("tom", ShellEvent.MAIL);
  }
}
