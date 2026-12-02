package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;
import io.github.sudhanshu.logsentinel.parser.CompositeLogParser;
import io.github.sudhanshu.logsentinel.parser.LogParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Orchestrates log parsing and stateful threat rule evaluation for batch files, stdin, and live streams.
 */
public final class LogSentinelEngine {

    private final LogParser parser;
    private final List<DetectionRule> rules;

    public LogSentinelEngine(DetectorConfig config) {
        this(CompositeLogParser.defaultParsers(), defaultRules(config));
    }

    public LogSentinelEngine(LogParser parser, List<DetectionRule> rules) {
        this.parser = parser;
        this.rules = List.copyOf(rules);
    }

    public static List<DetectionRule> defaultRules(DetectorConfig config) {
        return List.of(
                new BruteForceRule(config),
                new UsernameSprayRule(config),
                new HttpInjectionRule(config),
                new HttpDirectoryScanRule(config),
                new CompromiseAfterFailureRule(config)
        );
    }

    /**
     * Evaluates a single raw log line in streaming/watch mode and invokes {@code alertConsumer} for each alert.
     */
    public Optional<LogEvent> processLine(String line, String sourceFile, long lineNumber, Consumer<Alert> alertConsumer) {
        Optional<LogEvent> parsed = parser.parse(line, sourceFile, lineNumber);
        parsed.ifPresent(event -> {
            for (DetectionRule rule : rules) {
                rule.evaluate(event).ifPresent(alertConsumer);
            }
        });
        return parsed;
    }

    /**
     * Analyzes one or more files in chronological event order and returns an aggregated {@link AnalysisSummary}.
     */
    public AnalysisSummary analyzeFiles(List<Path> files, Severity minSeverity) throws IOException {
        List<LogEvent> events = new ArrayList<>();
        ReadStats stats = new ReadStats();

        for (Path file : files) {
            try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                readInto(reader, file.toString(), events, stats);
            }
        }

        events.sort(Comparator.comparing(LogEvent::timestamp));
        return evaluateEvents(stats.totalLines, stats.parsedEvents, stats.unparsedLines, events, minSeverity);
    }

    /**
     * Analyzes lines from standard input.
     */
    public AnalysisSummary analyzeStdin(Severity minSeverity) throws IOException {
        List<LogEvent> events = new ArrayList<>();
        ReadStats stats = new ReadStats();

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            readInto(reader, "<stdin>", events, stats);
        }

        events.sort(Comparator.comparing(LogEvent::timestamp));
        return evaluateEvents(stats.totalLines, stats.parsedEvents, stats.unparsedLines, events, minSeverity);
    }

    private void readInto(BufferedReader reader, String sourceName, List<LogEvent> events, ReadStats stats)
            throws IOException {
        String line;
        long lineNumber = 0;
        while ((line = reader.readLine()) != null) {
            lineNumber++;
            if (line.isBlank()) {
                continue;
            }
            stats.totalLines++;
            Optional<LogEvent> event = parser.parse(line, sourceName, lineNumber);
            if (event.isPresent()) {
                stats.parsedEvents++;
                events.add(event.get());
            } else {
                stats.unparsedLines++;
            }
        }
    }

    private static final class ReadStats {
        long totalLines;
        long parsedEvents;
        long unparsedLines;
    }

    private AnalysisSummary evaluateEvents(
            long totalLines,
            long parsedEventsCount,
            long unparsedLines,
            List<LogEvent> events,
            Severity minSeverity
    ) {
        List<Alert> alerts = new ArrayList<>();
        for (LogEvent event : events) {
            for (DetectionRule rule : rules) {
                rule.evaluate(event)
                        .filter(alert -> alert.severity().isAtLeast(minSeverity))
                        .ifPresent(alerts::add);
            }
        }

        Map<Severity, Long> bySeverity = new EnumMap<>(Severity.class);
        for (Severity severity : Severity.values()) {
            bySeverity.put(severity, 0L);
        }
        for (Alert alert : alerts) {
            bySeverity.merge(alert.severity(), 1L, Long::sum);
        }

        Map<String, Long> topIps = alerts.stream()
                .collect(Collectors.groupingBy(Alert::sourceIp, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10)
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue,
                        (a, b) -> a,
                        LinkedHashMap::new
                ));

        return new AnalysisSummary(totalLines, parsedEventsCount, unparsedLines, alerts, bySeverity, topIps);
    }
}
