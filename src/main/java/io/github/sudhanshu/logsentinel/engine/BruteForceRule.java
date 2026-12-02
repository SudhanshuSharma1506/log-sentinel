package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.List;
import java.util.Optional;

/**
 * Detects high-velocity authentication failures from a single source IP within a sliding window.
 */
public final class BruteForceRule implements DetectionRule {

    public static final String RULE_ID = "AUTH-BRUTE-FORCE";

    private final int threshold;
    private final SlidingWindowTracker<String> tracker;

    public BruteForceRule(DetectorConfig config) {
        this.threshold = config.bruteForceThreshold();
        this.tracker = new SlidingWindowTracker<>(config.window(), config.cooldown());
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public Optional<Alert> evaluate(LogEvent event) {
        if (!event.isAuthFailure()) {
            return Optional.empty();
        }
        String evidence = event.sourceFile() + ":" + event.lineNumber()
                + " target=" + event.target()
                + (event.username().isEmpty() ? "" : " user=" + event.username());

        List<SlidingWindowTracker.Entry<String>> entries = tracker.recordAndSnapshot(
                event.sourceIp(), event.timestamp(), event.username(), evidence
        );

        if (entries.size() < threshold) {
            return Optional.empty();
        }
        if (!tracker.tryAcquireAlertSlot(event.sourceIp(), event.timestamp())) {
            return Optional.empty();
        }

        Severity severity = entries.size() >= threshold * 2 ? Severity.CRITICAL : Severity.HIGH;
        return Optional.of(new Alert(
                RULE_ID,
                "Authentication Brute-Force Burst",
                severity,
                event.sourceIp(),
                event.timestamp(),
                entries.size() + " failed authentication attempts within sliding window",
                entries.size(),
                SlidingWindowTracker.recentEvidence(entries, 5)
        ));
    }
}
