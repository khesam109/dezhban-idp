package com.khesam.grants.api;

import java.time.Instant;
import java.util.*;

import com.khesam.grants.api.GrantStore.Access;
import com.khesam.grants.api.GrantStore.Grant;

/**
 * Persistence boundary for a trusted protocol adapter. Authenticate the confidential caller,
 * verify PKCE at initial exchange and check external factor trust before starting a write.
 * Never derive Owner from an unverified form parameter.
 */
public interface RefreshStore {
    record Owner(UUID registration, long revision) {}
    record Presentation(Grant grant, Instant absoluteExpiry, boolean spent) {}
    record Issued(String secret, Instant expiresAt, int generation) {
        @Override public String toString() { return "Issued[redacted]"; }
    }

    /** Repeat local checks on the original scope set after acquiring the locks. No remote I/O. */
    @FunctionalInterface interface LocalCheck { boolean permits(Grant grant); }

    /** Read-only evidence for preflight checks and signing. A spent digest must still reach replay handling. */
    Optional<Presentation> find(Owner caller, String secret);

    Optional<Issued> open(Owner caller, Grant grant, String code, Access candidate, LocalCheck check);

    /**
     * Empty means invalid_grant. A spent presentation may return empty after COMMITTING
     * family withdrawal. Pass no candidate for a known replay. Never retry a lost response.
     */
    Optional<Issued> rotate(Owner caller, String secret, Access candidate, LocalCheck check);

    /** Idempotent. Do not reveal whether the supplied token belongs to another registration. */
    void revoke(Owner caller, String secret);
}
