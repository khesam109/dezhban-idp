package com.khesam.authentication.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class FailureWindowTest {
    private final Instant start = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void firstFailureAnchorsWindowAndExactBoundaryStartsAnother() {
        var first = FailureWindow.CLEAR.failedAt(start);
        assertThat(first.failedAt(start.plusSeconds(899)).count()).isEqualTo(2);
        assertThat(first.failedAt(start.plusSeconds(900))).isEqualTo(
                new FailureWindow(1, start.plusSeconds(900), null));
    }

    @Test
    void lockStartsAtFifthFailureAndOutlivesCountingWindowWithoutExtension() {
        var fifth = start.plusSeconds(899);
        var state = new FailureWindow(4, start, null).failedAt(fifth);
        assertThat(state.lockedUntil()).isEqualTo(fifth.plusSeconds(900));
        assertThat(state.failedAt(fifth.plusSeconds(899))).isEqualTo(state);
        assertThat(state.lockedAt(fifth.plusSeconds(900))).isFalse();
        assertThat(state.failedAt(fifth.plusSeconds(900)).count()).isOne();
    }
}
