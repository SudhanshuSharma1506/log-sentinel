package io.github.sudhanshu.logsentinel.model;

import java.time.Duration;
import java.util.Objects;

/**
 * Configuration parameters controlling detection thresholds and sliding time windows.
 */
public record DetectorConfig(
        int bruteForceThreshold,
        int sprayDistinctUsersThreshold,
        int httpProbeThreshold,
        int compromisePriorFailuresThreshold,
        Duration window,
        Duration cooldown
) {
    public DetectorConfig {
        if (bruteForceThreshold < 2) {
            throw new IllegalArgumentException("bruteForceThreshold must be >= 2");
        }
        if (sprayDistinctUsersThreshold < 2) {
            throw new IllegalArgumentException("sprayDistinctUsersThreshold must be >= 2");
        }
        if (httpProbeThreshold < 2) {
            throw new IllegalArgumentException("httpProbeThreshold must be >= 2");
        }
        if (compromisePriorFailuresThreshold < 2) {
            throw new IllegalArgumentException("compromisePriorFailuresThreshold must be >= 2");
        }
        Objects.requireNonNull(window, "window must not be null");
        Objects.requireNonNull(cooldown, "cooldown must not be null");
        if (window.isZero() || window.isNegative()) {
            throw new IllegalArgumentException("window must be positive");
        }
        if (cooldown.isNegative()) {
            throw new IllegalArgumentException("cooldown must not be negative");
        }
    }

    public static DetectorConfig defaults() {
        return new DetectorConfig(
                5,
                4,
                5,
                3,
                Duration.ofSeconds(60),
                Duration.ofSeconds(60)
        );
    }
}
