/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.commandinjection;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Runs the lesson commands. The lesson is deliberately injectable, so this service contains what an
 * injected command can do: it only runs when the operator enabled it, the child gets a minimal
 * environment, every process the command starts is killed when it returns, and the number of
 * commands running at once is limited.
 */
@Service
public class CommandExecutionService {

  static final int MAX_CONCURRENT_PER_USER = 1;
  static final int MAX_CONCURRENT_TOTAL = 8;

  private static final int MAX_OUTPUT_BYTES = 64 * 1024;
  private static final long PROCESS_TIMEOUT_SECONDS = 5;
  private static final long OUTPUT_DRAIN_TIMEOUT_SECONDS = 1;
  private static final Path PROC = Path.of("/proc");
  private static final String UNIX_PATH = "/usr/local/bin:/usr/bin:/bin";
  private static final List<String> WINDOWS_SYSTEM_VARIABLES =
      List.of("SystemRoot", "windir", "ComSpec", "PATHEXT");

  private final boolean enabled;
  private final Optional<String> setsid = findSetsid();
  private final Semaphore totalSlots = new Semaphore(MAX_CONCURRENT_TOTAL);
  private final Map<String, Semaphore> userSlots = new ConcurrentHashMap<>();

  public CommandExecutionService(
      @Value("${webgoat.commandinjection.enabled:false}") boolean enabled) {
    this.enabled = enabled;
  }

  public boolean isEnabled() {
    return enabled;
  }

  public CommandExecutionResult execute(String owner, File workingDirectory, String command) {
    return execute(owner, workingDirectory, command, Map.of());
  }

  public CommandExecutionResult execute(
      String owner, File workingDirectory, String command, Map<String, String> environment) {
    String shell = isWindows() ? "cmd.exe" : "/bin/sh";
    String switchArg = isWindows() ? "/c" : "-c";
    return run(owner, workingDirectory, command, List.of(shell, switchArg, command), environment);
  }

  public CommandExecutionResult executeDirect(
      String owner, File workingDirectory, List<String> command, Map<String, String> environment) {
    if (command.isEmpty()) {
      return new CommandExecutionResult("", "", false, "No command provided", null, false);
    }
    return run(owner, workingDirectory, String.join(" ", command), command, environment);
  }

  static boolean isWindows() {
    return System.getProperty("os.name", "").toLowerCase(Locale.US).contains("win");
  }

  private CommandExecutionResult run(
      String owner,
      File workingDirectory,
      String displayCommand,
      List<String> command,
      Map<String, String> environment) {
    if (!enabled) {
      throw new ResponseStatusException(
          HttpStatus.FORBIDDEN, "commandinjection.execution.disabled");
    }
    Semaphore userSlot =
        userSlots.computeIfAbsent(
            Objects.requireNonNull(owner, "owner"), key -> new Semaphore(MAX_CONCURRENT_PER_USER));
    if (!userSlot.tryAcquire()) {
      throw new ResponseStatusException(
          HttpStatus.TOO_MANY_REQUESTS, "commandinjection.execution.busy");
    }
    try {
      if (!totalSlots.tryAcquire()) {
        throw new ResponseStatusException(
            HttpStatus.TOO_MANY_REQUESTS, "commandinjection.execution.busy");
      }
      try {
        return start(workingDirectory, displayCommand, command, environment);
      } finally {
        totalSlots.release();
      }
    } finally {
      userSlot.release();
    }
  }

  private CommandExecutionResult start(
      File workingDirectory,
      String displayCommand,
      List<String> command,
      Map<String, String> environment) {
    List<String> processCommand = new ArrayList<>();
    setsid.ifPresent(processCommand::add);
    processCommand.addAll(command);

    ProcessBuilder builder = new ProcessBuilder(processCommand);
    if (workingDirectory != null) {
      builder.directory(workingDirectory);
    }
    builder.redirectErrorStream(true);
    builder.environment().clear();
    builder.environment().putAll(minimalEnvironment());
    builder.environment().putAll(environment);

    boolean timedOut = false;
    String executionError = null;
    Integer exitCode = null;
    BoundedOutputCollector outputCollector = null;
    Thread outputReader = null;
    Process process = null;

    try {
      process = builder.start();
      process.getOutputStream().close();

      outputCollector = new BoundedOutputCollector(process.getInputStream());
      outputReader =
          Thread.ofVirtual().name("command-injection-output-reader").start(outputCollector);

      boolean finished = process.waitFor(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS);
      if (finished) {
        exitCode = process.exitValue();
      } else {
        timedOut = true;
      }
      // Leave the leader's stdout open so the reader can drain it; destroying a Process closes it.
      killStartedProcesses(process);

      outputReader.join(TimeUnit.SECONDS.toMillis(OUTPUT_DRAIN_TIMEOUT_SECONDS));
      if (outputReader.isAlive()) {
        timedOut = true;
        process.getInputStream().close();
        outputReader.interrupt();
        outputReader.join(100);
      }
    } catch (IOException e) {
      executionError = e.getMessage();
    } catch (InterruptedException e) {
      executionError = e.getMessage();
      Thread.currentThread().interrupt();
    } finally {
      if (process != null) {
        terminateProcessTree(process);
      }
    }

    String processOutput = outputCollector == null ? "" : outputCollector.output();
    boolean outputTruncated = outputCollector != null && outputCollector.truncated();
    if (outputTruncated) {
      processOutput += "\n[Output truncated]";
    }

    return new CommandExecutionResult(
        displayCommand, processOutput, timedOut, executionError, exitCode, outputTruncated);
  }

  /** Only what a shell needs to find the standard tools; no server configuration or secrets. */
  static Map<String, String> minimalEnvironment() {
    if (!isWindows()) {
      return Map.of("PATH", UNIX_PATH);
    }
    var environment = new HashMap<String, String>();
    for (String name : WINDOWS_SYSTEM_VARIABLES) {
      String value = System.getenv(name);
      if (value != null) {
        environment.put(name, value);
      }
    }
    String systemRoot = environment.getOrDefault("SystemRoot", "C:\\Windows");
    environment.put(
        "PATH",
        String.join(
            ";", systemRoot + "\\System32", systemRoot, systemRoot + "\\System32\\Wbem"));
    return environment;
  }

  /**
   * Kills the command and everything it started. With {@code setsid} the command leads its own
   * process group and session, so on Linux every process still in that group or session is killed,
   * including background processes that were re-parented after the shell exited.
   */
  private void terminateProcessTree(Process process) {
    killStartedProcesses(process);
    process.destroyForcibly();
    try {
      process.waitFor(1, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private void killStartedProcesses(Process process) {
    long leader = process.pid();
    process.toHandle().descendants().forEach(ProcessHandle::destroyForcibly);
    if (setsid.isPresent() && Files.isDirectory(PROC)) {
      for (int attempt = 0; attempt < 5; attempt++) {
        List<ProcessHandle> remaining =
            processesInGroupOrSession(leader).stream().filter(p -> p.pid() != leader).toList();
        if (remaining.isEmpty()) {
          break;
        }
        remaining.forEach(ProcessHandle::destroyForcibly);
      }
    }
    if (process.isAlive()) {
      process.toHandle().destroyForcibly();
    }
  }

  private static List<ProcessHandle> processesInGroupOrSession(long leader) {
    long self = ProcessHandle.current().pid();
    try (Stream<Path> entries = Files.list(PROC)) {
      return entries
          .map(path -> path.getFileName().toString())
          .filter(name -> !name.isEmpty() && name.chars().allMatch(Character::isDigit))
          .map(Long::parseLong)
          .filter(pid -> pid != self && belongsTo(pid, leader))
          .map(ProcessHandle::of)
          .flatMap(Optional::stream)
          .toList();
    } catch (IOException | RuntimeException e) {
      return List.of();
    }
  }

  private static boolean belongsTo(long pid, long leader) {
    try {
      String stat = Files.readString(PROC.resolve(Long.toString(pid)).resolve("stat"));
      // Fields after the command name: state ppid pgrp session ...
      String[] fields = stat.substring(stat.lastIndexOf(')') + 2).split(" ");
      return Long.parseLong(fields[2]) == leader || Long.parseLong(fields[3]) == leader;
    } catch (IOException | RuntimeException e) {
      return false;
    }
  }

  private static Optional<String> findSetsid() {
    if (isWindows()) {
      return Optional.empty();
    }
    return Stream.of("/usr/bin/setsid", "/bin/setsid")
        .filter(candidate -> Files.isExecutable(Path.of(candidate)))
        .findFirst();
  }

  private static final class BoundedOutputCollector implements Runnable {

    private final InputStream input;
    private final ByteArrayOutputStream output = new ByteArrayOutputStream();
    private boolean truncated;

    private BoundedOutputCollector(InputStream input) {
      this.input = input;
    }

    @Override
    public void run() {
      byte[] buffer = new byte[4096];
      try (input) {
        int bytesRead;
        while ((bytesRead = input.read(buffer)) != -1) {
          append(buffer, bytesRead);
        }
      } catch (IOException ignored) {
        // Closing the stream is how the timeout path releases a blocked reader.
      }
    }

    private synchronized void append(byte[] buffer, int bytesRead) {
      int remaining = MAX_OUTPUT_BYTES - output.size();
      if (remaining > 0) {
        output.write(buffer, 0, Math.min(remaining, bytesRead));
      }
      if (bytesRead > remaining) {
        truncated = true;
      }
    }

    private synchronized String output() {
      return output.toString(StandardCharsets.UTF_8);
    }

    private synchronized boolean truncated() {
      return truncated;
    }
  }

  public record CommandExecutionResult(
      String command,
      String output,
      boolean timedOut,
      String executionError,
      Integer exitCode,
      boolean outputTruncated) {}
}
