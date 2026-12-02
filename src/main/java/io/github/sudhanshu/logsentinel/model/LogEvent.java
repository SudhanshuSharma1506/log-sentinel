package io.github.sudhanshu.logsentinel.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Normalized immutable representation of a single parsed log line.
 */
public record LogEvent(
        Instant timestamp,
        String sourceIp,
        EventType type,
        String username,
        String target,
        int statusCode,
        String userAgent,
        String sourceFile,
        long lineNumber,
        String rawLine
) {
    public LogEvent {
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        Objects.requireNonNull(type, "type must not be null");
        sourceIp = sourceIp == null || sourceIp.isBlank() ? "unknown" : sourceIp.trim();
        username = username == null ? "" : username.trim();
        target = target == null ? "" : target.trim();
        userAgent = userAgent == null ? "" : userAgent.trim();
        sourceFile = sourceFile == null ? "<stdin>" : sourceFile;
        rawLine = rawLine == null ? "" : rawLine;
    }

    public boolean isAuthFailure() {
        return type == EventType.AUTH_FAILURE
                || type == EventType.SUDO_FAILURE
                || (type == EventType.HTTP_REQUEST && (statusCode == 401 || statusCode == 403) && isAuthEndpoint(target));
    }

    public boolean isAuthSuccess() {
        return type == EventType.AUTH_SUCCESS
                || (type == EventType.HTTP_REQUEST && statusCode >= 200 && statusCode < 300 && isAuthEndpoint(target));
    }

    private static boolean isAuthEndpoint(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        String lower = path.toLowerCase();
        return lower.contains("/login") || lower.contains("/auth") || lower.contains("/token") || lower.contains("/signin");
    }
}
