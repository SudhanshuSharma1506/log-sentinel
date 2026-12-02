package io.github.sudhanshu.logsentinel.parser;

import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.Year;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Linux syslog SSH ({@code sshd}) and {@code sudo} authentication log lines.
 */
public final class SshAuthLogParser implements LogParser {

    private static final Pattern SYSLOG_PREFIX = Pattern.compile(
            "^([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+(\\S+)\\s+(sshd|sudo)\\[\\d+]:\\s+(.+)$"
    );

    private static final Pattern SSH_FAILED = Pattern.compile(
            "^Failed\\s+\\S+\\s+for\\s+(?:invalid\\s+user\\s+)?(\\S+)\\s+from\\s+(\\S+)\\s+port\\s+\\d+.*$"
    );

    private static final Pattern SSH_ACCEPTED = Pattern.compile(
            "^Accepted\\s+\\S+\\s+for\\s+(\\S+)\\s+from\\s+(\\S+)\\s+port\\s+\\d+.*$"
    );

    private static final Pattern SSH_INVALID_USER = Pattern.compile(
            "^Invalid\\s+user\\s+(\\S+)\\s+from\\s+(\\S+).*$"
    );

    private static final Pattern SUDO_FAILURE = Pattern.compile(
            ".*authentication failure;.*"
    );
    private static final Pattern SUDO_RHOST = Pattern.compile("\\brhost=(\\S+)");
    private static final Pattern SUDO_USER = Pattern.compile("\\buser=(\\S+)");

    private static final DateTimeFormatter SYSLOG_TIME_FORMATTER = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendPattern("MMM")
            .appendLiteral(' ')
            .padNext(2, ' ')
            .appendValue(ChronoField.DAY_OF_MONTH)
            .appendPattern(" HH:mm:ss")
            .toFormatter(Locale.ENGLISH);

    private final int defaultYear;

    public SshAuthLogParser() {
        this(Year.now(ZoneOffset.UTC).getValue());
    }

    public SshAuthLogParser(int defaultYear) {
        this.defaultYear = defaultYear;
    }

    @Override
    public Optional<LogEvent> parse(String line, String sourceFile, long lineNumber) {
        if (line == null || line.isBlank()) {
            return Optional.empty();
        }
        Matcher prefix = SYSLOG_PREFIX.matcher(line.trim());
        if (!prefix.matches()) {
            return Optional.empty();
        }

        Instant timestamp = parseSyslogTimestamp(prefix.group(1));
        String host = prefix.group(2);
        String daemon = prefix.group(3);
        String message = prefix.group(4);

        if ("sshd".equals(daemon)) {
            Matcher failed = SSH_FAILED.matcher(message);
            if (failed.matches()) {
                return Optional.of(new LogEvent(
                        timestamp, failed.group(2), EventType.AUTH_FAILURE,
                        failed.group(1), "ssh@" + host, 0, "", sourceFile, lineNumber, line
                ));
            }
            Matcher invalid = SSH_INVALID_USER.matcher(message);
            if (invalid.matches()) {
                return Optional.of(new LogEvent(
                        timestamp, invalid.group(2), EventType.AUTH_FAILURE,
                        invalid.group(1), "ssh@" + host, 0, "", sourceFile, lineNumber, line
                ));
            }
            Matcher accepted = SSH_ACCEPTED.matcher(message);
            if (accepted.matches()) {
                return Optional.of(new LogEvent(
                        timestamp, accepted.group(2), EventType.AUTH_SUCCESS,
                        accepted.group(1), "ssh@" + host, 0, "", sourceFile, lineNumber, line
                ));
            }
        } else if ("sudo".equals(daemon)) {
            if (SUDO_FAILURE.matcher(message).matches()) {
                Matcher rhostMatcher = SUDO_RHOST.matcher(message);
                Matcher userMatcher = SUDO_USER.matcher(message);
                String rhost = rhostMatcher.find() ? rhostMatcher.group(1) : "localhost";
                String user = userMatcher.find() ? userMatcher.group(1) : "";
                return Optional.of(new LogEvent(
                        timestamp, rhost, EventType.SUDO_FAILURE,
                        user, "sudo@" + host, 0, "", sourceFile, lineNumber, line
                ));
            }
        }

        return Optional.empty();
    }

    private Instant parseSyslogTimestamp(String raw) {
        // Normalize multiple spaces (e.g., "Dec  3" -> "Dec  3" handled by padNext, collapse extra if >2)
        String normalized = raw.replaceAll("\\s+", " ");
        String[] parts = normalized.split(" ", 3);
        String formatted = parts[0] + " " + (parts[1].length() == 1 ? " " + parts[1] : parts[1]) + " " + parts[2];
        var temporal = SYSLOG_TIME_FORMATTER.parse(formatted);
        LocalDateTime dt = LocalDateTime.of(
                defaultYear,
                temporal.get(ChronoField.MONTH_OF_YEAR),
                temporal.get(ChronoField.DAY_OF_MONTH),
                temporal.get(ChronoField.HOUR_OF_DAY),
                temporal.get(ChronoField.MINUTE_OF_HOUR),
                temporal.get(ChronoField.SECOND_OF_MINUTE)
        );
        return dt.toInstant(ZoneOffset.UTC);
    }
}
