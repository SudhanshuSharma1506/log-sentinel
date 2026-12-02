package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Detects HTTP reconnaissance bursts (400/403/404 spikes and probing of sensitive paths).
 */
public final class HttpDirectoryScanRule implements DetectionRule {

    public static final String RULE_ID = "HTTP-DIRECTORY-SCAN";

    private static final Pattern SENSITIVE_PATH_PATTERN = Pattern.compile(
            "(?i)(/\\.env|/\\.git|/wp-login\\.php|/wp-admin|/phpmyadmin|/admin/config|/actuator)"
    );

    private final int scanThreshold;
    private final SlidingWindowTracker<String> scanTracker;

    public HttpDirectoryScanRule(DetectorConfig config) {
        this.scanThreshold = config.httpProbeThreshold();
        this.scanTracker = new SlidingWindowTracker<>(config.window(), config.cooldown());
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public Optional<Alert> evaluate(LogEvent event) {
        if (event.type() != EventType.HTTP_REQUEST) {
            return Optional.empty();
        }

        String decodedTarget = HttpInjectionRule.decodeLenient(event.target());
        if (!isScanResponse(event.statusCode(), decodedTarget)) {
            return Optional.empty();
        }

        String evidence = event.sourceFile() + ":" + event.lineNumber()
                + " [" + event.statusCode() + "] " + event.target();
        var entries = scanTracker.recordAndSnapshot(event.sourceIp(), event.timestamp(), event.target(), evidence);
        if (entries.size() < scanThreshold || !scanTracker.tryAcquireAlertSlot(event.sourceIp(), event.timestamp())) {
            return Optional.empty();
        }

        return Optional.of(new Alert(
                RULE_ID,
                "HTTP Reconnaissance / Directory Scan",
                Severity.MEDIUM,
                event.sourceIp(),
                event.timestamp(),
                entries.size() + " suspicious 4xx/probe HTTP requests within sliding window",
                entries.size(),
                SlidingWindowTracker.recentEvidence(entries, 5)
        ));
    }

    private static boolean isScanResponse(int statusCode, String target) {
        return statusCode == 400 || statusCode == 403 || statusCode == 404
                || SENSITIVE_PATH_PATTERN.matcher(target).find();
    }
}
