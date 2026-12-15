package com.khesam.identity.api;

import java.time.Instant;

public record ContactView(long id, ContactType type, String value, boolean primary,
                          Instant verifiedAt, ContactStatus status, long version) {
    @Override
    public String toString() {
        return "ContactView[redacted]";
    }
}
