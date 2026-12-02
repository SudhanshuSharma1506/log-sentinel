package io.github.sudhanshu.logsentinel.model;

/**
 * Normalized security event categories produced by log parsers.
 */
public enum EventType {
    AUTH_FAILURE,
    AUTH_SUCCESS,
    HTTP_REQUEST,
    SUDO_FAILURE,
    UNKNOWN
}
