package com.khesam.authentication.api;

import java.time.Instant;
import java.util.UUID;

/** The company service must cover the entire configured path, including any intermediates. */
public interface CertificateStatus {
    enum State { GOOD, REVOKED, UNKNOWN }
    record Decision(UUID requestId, String fingerprint, String profile, State status,
                    Instant checkedAt, Instant validUntil) {}

    Decision check(UUID requestId, String fingerprint, String profile);
}
