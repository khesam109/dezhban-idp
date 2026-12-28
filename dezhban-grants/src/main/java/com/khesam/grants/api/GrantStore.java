package com.khesam.grants.api;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Only the trusted protocol adapter may submit a verified exchange or report verified reuse. */
public interface GrantStore {
    record Proof(UUID subject, long user, long authenticator, String method, UUID attempt, UUID correlation,
                 Instant authenticatedAt, boolean reused) {}

    record Grant(UUID id, UUID registration, String client, long revision, String audience, Proof proof,
                 Set<String> scopes, String redirect, String challenge, Instant issued, Instant expires) {
        public Grant {
            scopes = Set.copyOf(scopes);
            if (scopes.isEmpty() || scopes.size() > 32) throw new IllegalArgumentException("Invalid scope count");
        }
        @Override public String toString() { return "Grant[redacted]"; }
    }

    record Binding(String jkt, String evidence, String profile, String policy) {
        @Override public String toString() { return "Binding[redacted]"; }
    }
    record Stored(Grant grant, boolean consumed, Binding binding) {
        public Stored(Grant grant, boolean consumed) { this(grant, consumed, null); }
    }
    record Access(UUID jti, String keyId, Instant issued, Instant expires) {}

    void issue(Grant grant, String code);
    Optional<Stored> find(String code);
    record Possession(String jkt, Instant issued) {}
    boolean redeem(UUID grant, String code, Access candidate);
    void replay(UUID grant, String code);
    boolean redeem(UUID grant, String code, Access candidate, Possession proof);
    void replay(UUID grant, String code, Possession proof);
}
