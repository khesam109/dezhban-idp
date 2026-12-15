package com.khesam.identity.api;

import java.time.Instant;

/**
 * Internal input from a trusted verifier. Never bind this record to an HTTP request.
 * The enrollment service must validate the proof, deadline and browser binding first.
 */
public record VerifiedMobileIdentity(String nationalId, PersonalDetails details, String mobile,
                                     Instant identityVerifiedAt, Instant mobileVerifiedAt) {
    @Override
    public String toString() {
        return "VerifiedMobileIdentity[redacted]";
    }
}
