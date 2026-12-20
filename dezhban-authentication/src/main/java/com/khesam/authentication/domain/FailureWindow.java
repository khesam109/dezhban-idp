package com.khesam.authentication.domain;

import java.time.Duration;
import java.time.Instant;

/** Fixed window anchored at the first failure. A lock can outlive that window. */
public record FailureWindow(int count, Instant startedAt, Instant lockedUntil) {
    public static final FailureWindow CLEAR = new FailureWindow(0, null, null);
    private static final Duration WINDOW = Duration.ofMinutes(15);
    private static final Duration LOCK = Duration.ofMinutes(15);

    public boolean lockedAt(Instant now) {
        return lockedUntil != null && now.isBefore(lockedUntil);
    }

    public FailureWindow failedAt(Instant now) {
        if (lockedAt(now)) return this;
        if (lockedUntil != null || startedAt == null || !now.isBefore(startedAt.plus(WINDOW))) {
            return new FailureWindow(1, now, null);
        }
        return new FailureWindow(count + 1, startedAt, count >= 4 ? now.plus(LOCK) : null);
    }
}
