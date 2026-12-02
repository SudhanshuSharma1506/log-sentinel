package io.github.sudhanshu.logsentinel;

import java.util.Objects;

/**
 * Lightweight assertion helpers for the zero-dependency test suite.
 */
final class Assertions {

    private Assertions() {
    }

    static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    static void assertFalse(boolean condition, String message) {
        if (condition) {
            throw new AssertionError(message);
        }
    }

    static void assertEquals(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(message + " | expected=" + expected + ", actual=" + actual);
        }
    }

    static void assertContains(String haystack, String needle, String message) {
        if (haystack == null || !haystack.contains(needle)) {
            throw new AssertionError(message + " | expected to contain '" + needle + "' in: " + haystack);
        }
    }
}
