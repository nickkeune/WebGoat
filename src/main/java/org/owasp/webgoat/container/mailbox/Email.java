/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.mailbox;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import java.io.Serializable;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.safety.Safelist;

@Data
@Builder
@AllArgsConstructor
@Entity
@NoArgsConstructor
public class Email implements Serializable {

  // Lesson mail may contain links (for example a password reset link), so allow basic formatting
  // and http(s) links, but nothing that can run script in the WebGoat origin.
  private static final Safelist SAFE_CONTENTS = Safelist.basic().addAttributes("a", "target");

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @JsonIgnore private LocalDateTime time = LocalDateTime.now();

  @Column(length = 1024)
  private String contents;

  private String sender;
  private String title;
  private String recipient;

  // Tracks whether the recipient has opened the mailbox since this mail arrived. "read" is a
  // reserved word in some databases, so the column is named read_flag. Used to show the number of
  // unread messages on the mailbox button. Server-controlled, so it is ignored on the incoming JSON
  // (a lesson delivering mail never sets it).
  @JsonIgnore
  @Column(name = "read_flag")
  private boolean read;

  /** The contents with everything except basic formatting and links removed, safe to render. */
  @JsonIgnore
  public String getSafeContents() {
    if (contents == null) {
      return "";
    }
    return Jsoup.clean(
        contents, "", SAFE_CONTENTS, new Document.OutputSettings().prettyPrint(false));
  }

  public String getSummary() {
    return "-" + this.contents.substring(0, Math.min(50, contents.length()));
  }

  public LocalDateTime getTimestamp() {
    return time;
  }

  public String getTime() {
    return DateTimeFormatter.ofPattern("h:mm a").format(time);
  }

  public String getShortSender() {
    return sender.substring(0, sender.indexOf("@"));
  }
}
