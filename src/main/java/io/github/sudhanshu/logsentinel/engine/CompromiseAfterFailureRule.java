package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Detects a potential compromise indicator when an authentication success follows multiple recent failures
 * from the same source IP within the active sliding window.
 */
public final class CompromiseAfterFailureRule implements DetectionRule {

    public static final String RULE_ID = "AUTH-SUCCESS-AFTER-FAILURES";

    private final int priorFailuresThreshold;
    private final SlidingWindowTracker<String> failureTracker;

    public CompromiseAfterFailureRule(DetectorConfig config) {
        this.priorFailuresThreshold = config.compromisePriorFailuresThreshold();
        this.failureTracker = new SlidingWindowTracker<>(config.window(), config.cooldown());
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public Optional<Alert> evaluate(LogEvent event) {
        if (event.isAuthFailure()) {
            String evidence = event.sourceFile() + ":" + event.lineNumber() + " FAILED user=" + event.username();
            failureTracker.recordAndSnapshot(event.sourceIp(), event.timestamp(), event.username(), evidence);
            return Optional.empty();
        }

        if (!event.isAuthSuccess()) {
            return Optional.empty();
        }

        var priorFailures = failureTracker.snapshot(event.sourceIp(), event.timestamp());
        if (priorFailures.size() < priorFailuresThreshold) {
            return Optional.empty();
        }

        // Clear prior failure state once triggered so subsequent normal logins don't re-fire.
        failureTracker.clear(event.sourceIp());
        if (!failureTracker.tryAcquireAlertSlot(event.sourceIp(), event.timestamp())) {
            return Optional.empty();
        }

        List<String> evidence = new ArrayList<>(SlidingWindowTracker.recentEvidence(priorFailures, 4));
        evidence.add(event.sourceFile() + ":" + event.lineNumber() + " ACCEPTED user=" + event.username());

        return Optional.of(new Alert(
                RULE_ID,
                "Successful Login Following Failed Attempts",
                Severity.CRITICAL,
                event.sourceIp(),
                event.timestamp(),
                "Authentication succeeded for '" + event.username() + "' after " + priorFailures.size() + " recent failures",
                priorFailures.size() + 1,
                evidence
        ));
    }
}
