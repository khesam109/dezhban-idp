package com.khesam.grants.api;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/** Deployment evidence only. No raw tokens, subjects or grant IDs cross this boundary. */
public interface SigningKeyUsage {
    record Snapshot(Instant databaseTime, Map<String, Instant> lastExpiry) {
        public Snapshot {
            Objects.requireNonNull(databaseTime);
            lastExpiry = Map.copyOf(lastExpiry);
        }
    }

    Snapshot read(int marginSeconds);
}
