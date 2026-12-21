package com.khesam.identity.api;

import com.khesam.identity.domain.IdentityPolicy;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;

/**
 * Internal input from a trusted verifier. Never bind this record to an HTTP request.
 * The enrollment service must validate the proof, deadline and browser binding first.
 */
public record VerifiedMobileIdentity(String nationalId, PersonalDetails details, String mobile,
                                     Instant identityVerifiedAt, Instant mobileVerifiedAt) {
    /** Reuse provisioning constraints before issuing any browser grant. */
    public VerifiedMobileIdentity validated(Instant now) {
        IdentityPolicy.mobileUsername(nationalId);
        return new VerifiedMobileIdentity(nationalId, IdentityPolicy.details(details, LocalDate.ofInstant(now, ZoneOffset.UTC)),
                IdentityPolicy.contact(ContactType.MOBILE, mobile), IdentityPolicy.evidence(identityVerifiedAt, now),
                IdentityPolicy.evidence(mobileVerifiedAt, now));
    }

    @Override
    public String toString() {
        return "VerifiedMobileIdentity[redacted]";
    }
}
