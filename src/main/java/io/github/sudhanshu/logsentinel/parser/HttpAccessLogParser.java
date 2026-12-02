package io.github.sudhanshu.logsentinel.parser;

import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Apache/Nginx Common and Combined HTTP access log lines.
 */
public final class HttpAccessLogParser implements LogParser {

    private static final Pattern CLF_PATTERN = Pattern.compile(
            "^(\\S+)\\s+\\S+\\s+(\\S+)\\s+\\[([^\\]]+)]\\s+\"([A-Z]+)\\s+(\\S+)(?:\\s+HTTP/[^\"]+)?\"\\s+(\\d{3})\\s+\\S+(?:\\s+\"[^\"]*\"\\s+\"([^\"]*)\")?.*$"
    );

    private static final DateTimeFormatter CLF_TIME_FORMATTER = DateTimeFormatter.ofPattern(
            "dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH
    );

    @Override
    public Optional<LogEvent> parse(String line, String sourceFile, long lineNumber) {
        if (line == null || line.isBlank()) {
            return Optional.empty();
        }
        Matcher matcher = CLF_PATTERN.matcher(line.trim());
        if (!matcher.matches()) {
            return Optional.empty();
        }

        String ip = matcher.group(1);
        String user = "-".equals(matcher.group(2)) ? "" : matcher.group(2);
        Instant timestamp = ZonedDateTime.parse(matcher.group(3), CLF_TIME_FORMATTER).toInstant();
        String method = matcher.group(4);
        String path = matcher.group(5);
        int status = Integer.parseInt(matcher.group(6));
        String userAgent = matcher.group(7) == null ? "" : matcher.group(7);

        return Optional.of(new LogEvent(
                timestamp,
                ip,
                EventType.HTTP_REQUEST,
                user,
                method + " " + path,
                status,
                userAgent,
                sourceFile,
                lineNumber,
                line
        ));
    }
}
