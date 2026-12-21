/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.vulnerablecomponents;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.test.web.servlet.ResultActions;

class VulnerableComponentsLessonTest extends LessonTest {

  private static String gadget(String... command) {
    var strings = new StringBuilder();
    for (String part : command) {
      strings.append("<string>").append(part).append("</string>");
    }
    return """
        <contact class='dynamic-proxy'>
        <interface>org.owasp.webgoat.lessons.vulnerablecomponents.Contact</interface>
          <handler class='java.beans.EventHandler'>
            <target class='java.lang.ProcessBuilder'>
              <command>%s</command>
            </target>
            <action>start</action>
          </handler>
        </contact>
        """
        .formatted(strings);
  }

  private ResultActions send(String payload) throws Exception {
    return mockMvc
        .perform(post("/VulnerableComponents/attack1").param("payload", payload))
        .andExpect(status().isOk());
  }

  @Test
  void contactIsCreatedWithoutSolvingTheAssignment() throws Exception {
    send("<contact><id>1</id><firstName>Bruce</firstName><lastName>Mayhew</lastName></contact>")
        .andExpect(jsonPath("$.lessonCompleted").value(false))
        .andExpect(jsonPath("$.feedback").value(containsString("You created contact")))
        .andExpect(jsonPath("$.feedback").value(containsString("Bruce")));
  }

  @Test
  void gadgetChainSolvesTheAssignmentWithoutStartingTheProgram(@TempDir Path dir)
      throws Exception {
    Path marker = dir.resolve("pwned");

    send(gadget("touch", marker.toString()))
        .andExpect(jsonPath("$.lessonCompleted").value(true))
        .andExpect(jsonPath("$.feedback").value(containsString("CVE-2013-7285")));

    assertThat(marker).doesNotExist();
    assertThat(Files.list(dir)).isEmpty();
  }

  @Test
  void gadgetInsideAnotherTypeIsRefused() throws Exception {
    send(
            """
            <sorted-set>
              <java.beans.EventHandler>
                <target class='java.lang.ProcessBuilder'>
                  <command><string>webgoat-program-that-does-not-exist</string></command>
                </target>
                <action>start</action>
              </java.beans.EventHandler>
            </sorted-set>
            """)
        .andExpect(jsonPath("$.lessonCompleted").value(false));
  }

  @Test
  void dynamicProxyAloneIsNotASolution() throws Exception {
    send("<contact class='dynamic-proxy'/>").andExpect(jsonPath("$.lessonCompleted").value(false));
  }

  @Test
  void eventHandlerWithoutProcessBuilderIsNotASolution() throws Exception {
    send(
            """
            <contact class='dynamic-proxy'>
            <interface>org.owasp.webgoat.lessons.vulnerablecomponents.Contact</interface>
              <handler class='java.beans.EventHandler'>
                <target class='java.lang.String'/>
                <action>length</action>
              </handler>
            </contact>
            """)
        .andExpect(jsonPath("$.lessonCompleted").value(false));
  }

  @Test
  void otherTypesAreRefused() throws Exception {
    send("<java.io.File>webgoat</java.io.File>")
        .andExpect(jsonPath("$.lessonCompleted").value(false))
        .andExpect(jsonPath("$.feedback").value(containsString("could not be deserialized")));
  }

  @Test
  void nullIsNotASolution() throws Exception {
    send("<null/>").andExpect(jsonPath("$.lessonCompleted").value(false));
  }

  @Test
  void invalidXmlIsRefused() throws Exception {
    send("bullssjfs")
        .andExpect(jsonPath("$.lessonCompleted").value(false))
        .andExpect(jsonPath("$.feedback").value(containsString("could not be deserialized")));
  }
}
