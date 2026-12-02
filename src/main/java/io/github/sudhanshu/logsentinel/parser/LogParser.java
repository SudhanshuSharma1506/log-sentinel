package io.github.sudhanshu.logsentinel.parser;

import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.util.Optional;

/**
 * Strategy interface for converting raw log lines into normalized {@link LogEvent} instances.
 */
public interface LogParser {

    /**
     * Attempts to parse a single raw log line.
     *
     * @param line       raw line text
     * @param sourceFile originating file path or stream name
     * @param lineNumber 1-based line number
     * @return parsed event if this parser recognizes the line format
     */
    Optional<LogEvent> parse(String line, String sourceFile, long lineNumber);
}
