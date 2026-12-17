package com.khesam.identity.api;

import java.time.Instant;

public record ProfileView(long userId, String nationalId, PersonalDetails details,
                          Instant identityVerifiedAt, long version) {
    @Override
    public String toString() {
        return "ProfileView[redacted]";
    }
}
