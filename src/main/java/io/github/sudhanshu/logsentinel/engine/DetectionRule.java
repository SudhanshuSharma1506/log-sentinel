package io.github.sudhanshu.logsentinel.engine;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.LogEvent;

import java.util.Optional;

/**
 * Stateful or stateless security rule evaluated against normalized {@link LogEvent} streams.
 */
public interface DetectionRule {

    String id();

    Optional<Alert> evaluate(LogEvent event);
}
