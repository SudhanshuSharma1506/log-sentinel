package io.github.sudhanshu.logsentinel.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Security alert emitted by a {@code DetectionRule}.
 */
public record Alert(
        String ruleId,
        String title,
        Severity severity,
        String sourceIp,
        Instant detectedAt,
        String summary,
        int eventCount,
        List<String> evidence
) {
    public Alert {
        Objects.requireNonNull(ruleId, "ruleId must not be null");
        Objects.requireNonNull(title, "title must not be null");
        Objects.requireNonNull(severity, "severity must not be null");
        Objects.requireNonNull(detectedAt, "detectedAt must not be null");
        sourceIp = sourceIp == null ? "unknown" : sourceIp;
        summary = summary == null ? "" : summary;
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }
}
