package com.khesam.authentication.api;

import java.time.Instant;
import java.util.UUID;

public interface Enrollments {
    record Handoff(String ticket, String code, Instant ticketExpiresAt) {
        @Override public String toString() { return "Enrollment handoff [redacted]"; }
    }

    /** Kept exclusively in the anonymous server session. */
    record Binding(UUID id, String nonce, Instant expiresAt) {
        @Override public String toString() { return "Enrollment binding [redacted]"; }
    }

    enum Result { COMPLETED, WEAK_PASSWORD, REJECTED }
    Handoff issue(String correlationId);
    Binding claim(String ticket, String code);
    Result complete(Binding binding, String password);
    void expireBatch();
}
