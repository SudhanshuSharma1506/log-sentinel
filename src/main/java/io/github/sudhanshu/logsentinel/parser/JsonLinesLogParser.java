package io.github.sudhanshu.logsentinel.parser;

import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Parses structured JSON Lines ({@code .jsonl}) security event logs without external JSON dependencies.
 */
public final class JsonLinesLogParser implements LogParser {

    @Override
    public Optional<LogEvent> parse(String line, String sourceFile, long lineNumber) {
        if (line == null) {
            return Optional.empty();
        }
        String trimmed = line.trim();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            return Optional.empty();
        }

        Map<String, String> fields = parseFlatJsonObject(trimmed);
        if (fields.isEmpty()) {
            return Optional.empty();
        }

        String rawTs = firstNonBlank(fields, "timestamp", "ts", "time");
        String ip = firstNonBlank(fields, "ip", "sourceIp", "src_ip", "clientIp");
        if (rawTs == null || ip == null) {
            return Optional.empty();
        }

        Instant timestamp;
        try {
            timestamp = Instant.parse(rawTs);
        } catch (Exception ex) {
            return Optional.empty();
        }

        EventType type = parseEventType(firstNonBlank(fields, "event", "type", "eventType"));
        String user = nonNull(firstNonBlank(fields, "user", "username", "actor"));
        String target = nonNull(firstNonBlank(fields, "path", "target", "uri"));
        String userAgent = nonNull(firstNonBlank(fields, "userAgent", "user_agent", "ua"));
        int status = parseIntOrZero(firstNonBlank(fields, "status", "statusCode"));

        return Optional.of(new LogEvent(
                timestamp, ip, type, user, target, status, userAgent, sourceFile, lineNumber, line
        ));
    }

    private static EventType parseEventType(String raw) {
        if (raw == null) {
            return EventType.UNKNOWN;
        }
        return switch (raw.trim().toUpperCase()) {
            case "AUTH_FAILURE", "LOGIN_FAILED", "FAILED_AUTH" -> EventType.AUTH_FAILURE;
            case "AUTH_SUCCESS", "LOGIN_SUCCESS", "ACCEPTED" -> EventType.AUTH_SUCCESS;
            case "HTTP_REQUEST", "HTTP", "ACCESS" -> EventType.HTTP_REQUEST;
            case "SUDO_FAILURE", "SUDO_FAIL" -> EventType.SUDO_FAILURE;
            default -> EventType.UNKNOWN;
        };
    }

    private static String firstNonBlank(Map<String, String> map, String... keys) {
        for (String key : keys) {
            String value = map.get(key);
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private static String nonNull(String value) {
        return value == null ? "" : value;
    }

    private static int parseIntOrZero(String raw) {
        if (raw == null) {
            return 0;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ex) {
            return 0;
        }
    }

    /**
     * Minimal RFC 8259 flat object parser supporting string, number, boolean, and null values.
     */
    static Map<String, String> parseFlatJsonObject(String json) {
        Map<String, String> result = new HashMap<>();
        int i = 1; // skip '{'
        int len = json.length() - 1; // exclude '}'
        while (i < len) {
            i = skipWhitespace(json, i, len);
            if (i >= len) {
                break;
            }
            if (json.charAt(i) == ',') {
                i++;
                continue;
            }
            if (json.charAt(i) != '"') {
                return Map.of();
            }
            ParsedToken keyToken = readString(json, i, len);
            if (keyToken == null) {
                return Map.of();
            }
            i = skipWhitespace(json, keyToken.nextIndex(), len);
            if (i >= len || json.charAt(i) != ':') {
                return Map.of();
            }
            i = skipWhitespace(json, i + 1, len);
            if (i >= len) {
                return Map.of();
            }
            if (json.charAt(i) == '"') {
                ParsedToken valToken = readString(json, i, len);
                if (valToken == null) {
                    return Map.of();
                }
                result.put(keyToken.value(), valToken.value());
                i = valToken.nextIndex();
            } else {
                int start = i;
                while (i < len && json.charAt(i) != ',' && !Character.isWhitespace(json.charAt(i))) {
                    i++;
                }
                String literal = json.substring(start, i);
                if (!"null".equals(literal)) {
                    result.put(keyToken.value(), literal);
                }
            }
        }
        return result;
    }

    private static int skipWhitespace(String s, int idx, int limit) {
        while (idx < limit && Character.isWhitespace(s.charAt(idx))) {
            idx++;
        }
        return idx;
    }

    private static ParsedToken readString(String s, int quoteIdx, int limit) {
        StringBuilder sb = new StringBuilder();
        int i = quoteIdx + 1;
        while (i < limit) {
            char c = s.charAt(i++);
            if (c == '"') {
                return new ParsedToken(sb.toString(), i);
            }
            if (c == '\\') {
                if (i >= limit) {
                    return null;
                }
                char esc = s.charAt(i++);
                switch (esc) {
                    case '"', '\\', '/' -> sb.append(esc);
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 > limit) {
                            return null;
                        }
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    private record ParsedToken(String value, int nextIndex) {
    }
}
