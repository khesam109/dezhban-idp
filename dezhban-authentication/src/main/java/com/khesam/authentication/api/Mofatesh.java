package com.khesam.authentication.api;

import com.khesam.identity.api.VerifiedMobileIdentity;
import java.time.Instant;

/** Authenticated server-to-server retrieval. No browser data is authoritative. */
public interface Mofatesh {
    Evidence retrieve(String correlationId);

    record Evidence(String correlationId, String purpose, String status, Instant startedAt,
                    Instant expiresAt, VerifiedMobileIdentity identity) {
        @Override public String toString() { return "Mofatesh evidence [redacted]"; }
    }

    /** A definitive refusal is distinct from a service outage. */
    final class Rejected extends RuntimeException {}
    final class Unavailable extends RuntimeException {}
}
