package io.github.sudhanshu.logsentinel.model;

/**
 * Alert severity ordered from lowest to highest impact.
 */
public enum Severity {
    LOW(1),
    MEDIUM(2),
    HIGH(3),
    CRITICAL(4);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    public int weight() {
        return weight;
    }

    public boolean isAtLeast(Severity threshold) {
        return this.weight >= threshold.weight;
    }
}
