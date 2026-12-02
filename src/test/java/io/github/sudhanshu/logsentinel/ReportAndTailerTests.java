package io.github.sudhanshu.logsentinel;

import io.github.sudhanshu.logsentinel.cli.CliArgs;
import io.github.sudhanshu.logsentinel.engine.LogSentinelEngine;
import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.Severity;
import io.github.sudhanshu.logsentinel.report.CsvReportFormatter;
import io.github.sudhanshu.logsentinel.report.JsonReportFormatter;
import io.github.sudhanshu.logsentinel.watch.LogTailer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.sudhanshu.logsentinel.Assertions.assertContains;
import static io.github.sudhanshu.logsentinel.Assertions.assertEquals;
import static io.github.sudhanshu.logsentinel.Assertions.assertTrue;

final class ReportAndTailerTests {

    void jsonAndCsvFormattersEscapeSpecialCharacters() {
        Alert alert = new Alert(
                "HTTP-INJECTION-PROBE",
                "Probe, \"Quoted\"",
                Severity.CRITICAL,
                "198.51.100.99",
                Instant.parse("2026-12-03T01:11:05Z"),
                "Line1\nLine2 with \"quotes\"",
                1,
                List.of("access.log:4 \"GET /?q=1\"")
        );
        AnalysisSummary summary = new AnalysisSummary(
                1, 1, 0,
                List.of(alert),
                Map.of(Severity.CRITICAL, 1L),
                Map.of("198.51.100.99", 1L)
        );

        String json = new JsonReportFormatter().formatSummary(summary);
        assertContains(json, "\\\"Quoted\\\"", "JSON must escape quotes");
        assertContains(json, "Line1\\nLine2", "JSON must escape newlines");

        String csv = new CsvReportFormatter().formatSummary(summary);
        assertContains(csv, "\"Probe, \"\"Quoted\"\"\"", "CSV must quote and double-escape quotes");
    }

    void tailerDetectsAppendsAndLogRotation() throws IOException {
        Path tempLog = Files.createTempFile("logsentinel-tail-", ".log");
        try {
            DetectorConfig config = new DetectorConfig(3, 3, 3, 2, Duration.ofSeconds(60), Duration.ofSeconds(60));
            LogSentinelEngine engine = new LogSentinelEngine(config);
            LogTailer tailer = new LogTailer(tempLog, engine, Severity.LOW, Duration.ofMillis(10), true);

            List<Alert> alerts = new ArrayList<>();
            String lines = """
                    Dec  3 01:20:01 host sshd[10]: Failed password for root from 203.0.113.1 port 1001 ssh2
                    Dec  3 01:20:02 host sshd[11]: Failed password for root from 203.0.113.1 port 1002 ssh2
                    Dec  3 01:20:03 host sshd[12]: Failed password for root from 203.0.113.1 port 1003 ssh2
                    """;
            Files.writeString(tempLog, lines, StandardCharsets.UTF_8);

            int read1 = tailer.pollOnce(alerts::add);
            assertEquals(3, read1, "Tailer should read 3 appended lines");
            assertEquals(1, alerts.size(), "Tailer should trigger 1 brute force alert");

            // Simulate log truncation/rotation to a shorter file, poll, then append 3rd line
            String rotatedLines = """
                    Dec  3 01:22:01 host sshd[20]: Failed password for ops from 203.0.113.2 port 2001 ssh2
                    Dec  3 01:22:02 host sshd[21]: Failed password for ops from 203.0.113.2 port 2002 ssh2
                    """;
            Files.writeString(tempLog, rotatedLines, StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING);
            int readAfterTruncate = tailer.pollOnce(alerts::add);
            assertEquals(2, readAfterTruncate, "Tailer should rewind on truncation and read 2 new lines");

            Files.writeString(tempLog,
                    "Dec  3 01:22:03 host sshd[22]: Failed password for ops from 203.0.113.2 port 2003 ssh2\n",
                    StandardCharsets.UTF_8, StandardOpenOption.APPEND);

            int readAfterAppend = tailer.pollOnce(alerts::add);
            assertEquals(1, readAfterAppend, "Tailer should read 1 newly appended line");
            assertEquals(2, alerts.size(), "Second burst after rotation should emit 2nd alert");
        } finally {
            Files.deleteIfExists(tempLog);
        }
    }

    void parsesCliOptionsProperly() {
        CliArgs cli = CliArgs.parse(new String[]{
                "analyze", "samples/auth.log", "--format", "json", "--threshold", "4",
                "--window", "120", "--min-severity", "high", "--fail-on-alert"
        });
        assertEquals("analyze", cli.command(), "Command");
        assertEquals("json", cli.format(), "Format");
        assertEquals(4, cli.config().bruteForceThreshold(), "Threshold");
        assertEquals(Duration.ofSeconds(120), cli.config().window(), "Window");
        assertEquals(Severity.HIGH, cli.minSeverity(), "Min severity");
        assertTrue(cli.failOnAlert(), "Fail on alert flag");
    }
}
