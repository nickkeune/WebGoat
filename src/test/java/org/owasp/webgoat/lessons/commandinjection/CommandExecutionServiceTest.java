/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.commandinjection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class CommandExecutionServiceTest {

  private final CommandExecutionService service = new CommandExecutionService(true);

  @Test
  void shouldDrainAndLimitLargeOutput() {
    String command =
        CommandExecutionService.isWindows()
            ? "for /L %i in (1,1,10000) do @echo 01234567890123456789"
            : "yes 01234567890123456789 | head -c 100000";

    var result = service.execute("alice", null, command);

    assertThat(result.timedOut()).isFalse();
    assertThat(result.outputTruncated()).isTrue();
    assertThat(result.output()).endsWith("[Output truncated]");
  }

  @Test
  void shouldKeepTheOutputOfACommandThatExitedNormally() {
    for (int run = 0; run < 25; run++) {
      var result = service.execute("alice", null, "echo lesson-output");

      assertThat(result.exitCode()).isZero();
      assertThat(result.output()).contains("lesson-output");
    }
  }

  @Test
  void shouldStopACommandAndItsChildAtTheTimeout() {
    assumeFalse(CommandExecutionService.isWindows());

    long startedAt = System.nanoTime();
    var result = service.execute("alice", null, "sleep 30 & wait");
    Duration elapsed = Duration.ofNanos(System.nanoTime() - startedAt);

    assertThat(result.timedOut()).isTrue();
    assertThat(elapsed).isLessThan(Duration.ofSeconds(8));
  }

  @Test
  void shouldNotRunAnythingUnlessTheOperatorEnabledIt() {
    var disabled = new CommandExecutionService(false);

    assertThatThrownBy(() -> disabled.execute("alice", null, "echo hi"))
        .isInstanceOfSatisfying(
            ResponseStatusException.class,
            e -> {
              assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
              assertThat(e.getReason()).isEqualTo("commandinjection.execution.disabled");
            });
  }

  @Test
  void shouldNotPassTheServerEnvironmentToTheCommand() {
    String command = CommandExecutionService.isWindows() ? "set" : "env";

    var result = service.execute("alice", null, command, Map.of("LESSON_TOKEN", "value"));

    assertThat(result.output()).contains("LESSON_TOKEN=value");
    assertThat(System.getenv())
        .allSatisfy(
            (name, value) -> {
              if (!CommandExecutionService.minimalEnvironment().containsKey(name)
                  && !name.equals("PWD")
                  && !name.equals("SHLVL")
                  && !name.equals("_")
                  && !name.equals("OLDPWD")) {
                assertThat(result.output().lines()).noneMatch(line -> line.startsWith(name + "="));
              }
            });
  }

  @Test
  void shouldKillBackgroundProcessesWhenTheCommandReturns() throws Exception {
    assumeFalse(CommandExecutionService.isWindows());
    assumeTrue(Files.isExecutable(Path.of("/usr/bin/setsid")) && Files.isDirectory(Path.of("/proc")));
    String marker = "webgoat-" + UUID.randomUUID();

    var result =
        service.execute(
            "alice", null, "nohup sh -c 'sleep 600; : " + marker + "' >/dev/null 2>&1 & echo started");

    assertThat(result.output()).contains("started");
    assertThat(result.timedOut()).isFalse();
    Thread.sleep(200);
    assertThat(
            ProcessHandle.allProcesses()
                .map(p -> p.info().commandLine().orElse(""))
                .filter(commandLine -> commandLine.contains(marker)))
        .isEmpty();
  }

  @Test
  void shouldRunOneCommandAtATimePerUser() throws Exception {
    assumeFalse(CommandExecutionService.isWindows());
    var running = CompletableFuture.supplyAsync(() -> service.execute("alice", null, "sleep 2"));
    Thread.sleep(500);

    assertThatThrownBy(() -> service.execute("alice", null, "echo second"))
        .isInstanceOfSatisfying(
            ResponseStatusException.class,
            e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS));
    assertThat(service.execute("bob", null, "echo other").output()).contains("other");

    running.get();
    assertThat(service.execute("alice", null, "echo again").output()).contains("again");
  }
}
