package io.github.sudhanshu.logsentinel.model;

import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregated analysis metrics and alerts produced after analyzing a batch of logs.
 */
public record AnalysisSummary(
        long totalLines,
        long parsedEvents,
        long unparsedLines,
        List<Alert> alerts,
        Map<Severity, Long> alertsBySeverity,
        Map<String, Long> topOffendingIps
) {
    public AnalysisSummary {
        alerts = alerts == null ? List.of() : List.copyOf(alerts);
        alertsBySeverity = alertsBySeverity == null || alertsBySeverity.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new EnumMap<>(alertsBySeverity));
        topOffendingIps = topOffendingIps == null || topOffendingIps.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(topOffendingIps));
    }
}
