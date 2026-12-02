package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Detects password-spraying or account enumeration where a single IP fails across many distinct usernames.
 */
public final class UsernameSprayRule implements DetectionRule {

    public static final String RULE_ID = "AUTH-USERNAME-SPRAY";

    private final int distinctUsersThreshold;
    private final SlidingWindowTracker<String> tracker;

    public UsernameSprayRule(DetectorConfig config) {
        this.distinctUsersThreshold = config.sprayDistinctUsersThreshold();
        this.tracker = new SlidingWindowTracker<>(config.window(), config.cooldown());
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public Optional<Alert> evaluate(LogEvent event) {
        if (!event.isAuthFailure() || event.username().isBlank()) {
            return Optional.empty();
        }
        String evidence = event.sourceFile() + ":" + event.lineNumber() + " user=" + event.username();
        List<SlidingWindowTracker.Entry<String>> entries = tracker.recordAndSnapshot(
                event.sourceIp(), event.timestamp(), event.username(), evidence
        );

        Set<String> distinctUsers = new LinkedHashSet<>();
        for (var entry : entries) {
            distinctUsers.add(entry.payload());
        }
        if (distinctUsers.size() < distinctUsersThreshold) {
            return Optional.empty();
        }
        if (!tracker.tryAcquireAlertSlot(event.sourceIp(), event.timestamp())) {
            return Optional.empty();
        }

        return Optional.of(new Alert(
                RULE_ID,
                "Password Spray / Username Enumeration",
                Severity.HIGH,
                event.sourceIp(),
                event.timestamp(),
                distinctUsers.size() + " distinct usernames targeted: " + String.join(", ", distinctUsers),
                entries.size(),
                SlidingWindowTracker.recentEvidence(entries, 5)
        ));
    }
}
