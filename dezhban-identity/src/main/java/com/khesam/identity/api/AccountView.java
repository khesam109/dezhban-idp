package com.khesam.identity.api;

import java.time.Instant;
import java.util.UUID;

/** Safe for policy decisions without fetching contact or profile data. */
public record AccountView(long id, UUID subject, AccountType type, boolean enabled,
                          Instant notBefore, long version) {

    public boolean acceptsEvidenceAt(Instant issuedAt) {
        return enabled && issuedAt != null && (notBefore == null || !issuedAt.isBefore(notBefore));
    }
}
