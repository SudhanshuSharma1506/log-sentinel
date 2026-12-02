package io.github.sudhanshu.logsentinel.engine;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe sliding time-window tracker keyed by source IP with alert cooldown suppression.
 *
 * @param <T> payload retained per event inside the active window
 */
public final class SlidingWindowTracker<T> {

    public record Entry<T>(Instant timestamp, T payload, String evidence) {
    }

    private final Duration window;
    private final Duration cooldown;
    private final Map<String, Deque<Entry<T>>> windowsByIp = new ConcurrentHashMap<>();
    private final Map<String, Instant> lastAlertByIp = new ConcurrentHashMap<>();

    public SlidingWindowTracker(Duration window, Duration cooldown) {
        this.window = window;
        this.cooldown = cooldown;
    }

    /**
     * Records an item for {@code key} and evicts expired entries older than {@code timestamp - window}.
     *
     * @return immutable snapshot of current entries inside the active window
     */
    public List<Entry<T>> recordAndSnapshot(String key, Instant timestamp, T payload, String evidence) {
        Deque<Entry<T>> deque = windowsByIp.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (deque) {
            deque.addLast(new Entry<>(timestamp, payload, evidence));
            Instant cutoff = timestamp.minus(window);
            while (!deque.isEmpty() && deque.peekFirst().timestamp().isBefore(cutoff)) {
                deque.removeFirst();
            }
            return List.copyOf(deque);
        }
    }

    /**
     * Returns a snapshot of non-expired entries for {@code key} without adding a new entry.
     */
    public List<Entry<T>> snapshot(String key, Instant now) {
        Deque<Entry<T>> deque = windowsByIp.get(key);
        if (deque == null) {
            return List.of();
        }
        synchronized (deque) {
            Instant cutoff = now.minus(window);
            while (!deque.isEmpty() && deque.peekFirst().timestamp().isBefore(cutoff)) {
                deque.removeFirst();
            }
            return List.copyOf(deque);
        }
    }

    /**
     * Clears the window state for {@code key}.
     */
    public void clear(String key) {
        Deque<Entry<T>> deque = windowsByIp.get(key);
        if (deque != null) {
            synchronized (deque) {
                deque.clear();
            }
        }
    }

    /**
     * Checks cooldown for {@code key} and atomically marks {@code now} if an alert should be emitted.
     */
    public boolean tryAcquireAlertSlot(String key, Instant now) {
        final boolean[] acquired = {false};
        lastAlertByIp.compute(key, (ignored, last) -> {
            if (last == null || !now.isBefore(last.plus(cooldown))) {
                acquired[0] = true;
                return now;
            }
            return last;
        });
        return acquired[0];
    }

    public static <T> List<String> recentEvidence(List<Entry<T>> entries, int maxItems) {
        int start = Math.max(0, entries.size() - maxItems);
        List<String> out = new ArrayList<>(entries.size() - start);
        for (int i = start; i < entries.size(); i++) {
            out.add(entries.get(i).evidence());
        }
        return List.copyOf(out);
    }
}
