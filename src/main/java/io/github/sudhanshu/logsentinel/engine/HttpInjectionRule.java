package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Detects HTTP exploitation probes (SQL injection, path traversal, and XSS) in URL-decoded request targets.
 */
public final class HttpInjectionRule implements DetectionRule {

    public static final String RULE_ID = "HTTP-INJECTION-PROBE";

    private static final Pattern SQLI_PATTERN = Pattern.compile(
            "(?i)(union\\s+select|or\\s+1=1|sleep\\(|benchmark\\(|information_schema|;--|'|%27)"
    );
    private static final Pattern TRAVERSAL_PATTERN = Pattern.compile(
            "(?i)(\\.\\./|\\.\\.\\\\|/etc/passwd|/proc/self|win\\.ini)"
    );
    private static final Pattern XSS_PATTERN = Pattern.compile(
            "(?i)(<script|onerror=|onload=|javascript:)"
    );

    private final SlidingWindowTracker<String> cooldownTracker;

    public HttpInjectionRule(DetectorConfig config) {
        this.cooldownTracker = new SlidingWindowTracker<>(config.window(), config.cooldown());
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

        String decodedTarget = decodeLenient(event.target());
        String signatureHit = matchAttackSignature(decodedTarget);
        if (signatureHit == null) {
            return Optional.empty();
        }

        String key = event.sourceIp() + "|" + signatureHit;
        String evidence = event.sourceFile() + ":" + event.lineNumber()
                + " [" + event.statusCode() + "] " + event.target();
        var entries = cooldownTracker.recordAndSnapshot(key, event.timestamp(), signatureHit, evidence);
        if (!cooldownTracker.tryAcquireAlertSlot(key, event.timestamp())) {
            return Optional.empty();
        }

        return Optional.of(new Alert(
                RULE_ID,
                "Suspicious HTTP " + signatureHit + " Probe",
                Severity.CRITICAL,
                event.sourceIp(),
                event.timestamp(),
                "Detected " + signatureHit + " pattern in HTTP request: " + event.target(),
                entries.size(),
                SlidingWindowTracker.recentEvidence(entries, 3)
        ));
    }

    private static String matchAttackSignature(String target) {
        if (SQLI_PATTERN.matcher(target).find()) {
            return "SQL Injection";
        }
        if (TRAVERSAL_PATTERN.matcher(target).find()) {
            return "Path Traversal";
        }
        if (XSS_PATTERN.matcher(target).find()) {
            return "XSS";
        }
        return null;
    }

    static String decodeLenient(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return value;
        }
    }
}
