package io.github.sudhanshu.logsentinel.parser;

import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.util.List;
import java.util.Optional;

/**
 * Tries each registered {@link LogParser} in order until one recognizes the log line.
 */
public final class CompositeLogParser implements LogParser {

    private final List<LogParser> delegates;

    public CompositeLogParser(List<LogParser> delegates) {
        this.delegates = List.copyOf(delegates);
    }

    public static CompositeLogParser defaultParsers() {
        return new CompositeLogParser(List.of(
                new JsonLinesLogParser(),
                new SshAuthLogParser(),
                new HttpAccessLogParser()
        ));
    }

    @Override
    public Optional<LogEvent> parse(String line, String sourceFile, long lineNumber) {
        for (LogParser parser : delegates) {
            Optional<LogEvent> event = parser.parse(line, sourceFile, lineNumber);
            if (event.isPresent()) {
                return event;
            }
        }
        return Optional.empty();
    }
}
