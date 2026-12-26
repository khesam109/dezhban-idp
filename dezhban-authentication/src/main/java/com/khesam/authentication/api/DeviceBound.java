package com.khesam.authentication.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Internal only. None of these records are HTTP request models or servlet principals. */
public interface DeviceBound {
    enum Purpose { ENROLL, AUTHENTICATE }
    enum Platform { ANDROID, IOS }

    // Only the trusted protocol adapter may construct this after checking the app, callback,
    // PKCE transaction and initial proof of possession. Never deserialize from an app.
    record Handoff(String issuer, UUID transaction, UUID registration, long revision, LoginContext context,
                   Instant deadline, UUID installationTag, String installationSpki, String profile, PasswordPrincipal password,
                   String requestDigest, String policyVersion) {
        @Override public String toString() { return "Handoff [redacted]"; }
    }

    /** Resolve the active first-party registration again in the decision transaction. */
    interface Clients {
        boolean current(Handoff flow, Instant evidenceTime);
    }

    // Binary values at this boundary use canonical unpadded base64url.
    record Challenge(UUID id, Instant expiresAt, String transcript) {}
    record Enrollment(String publicKey, String label, String evidence) {
        @Override public String toString() { return "Enrollment [redacted]"; }
    }
    record Response(UUID challenge, String installationSignature, String credentialSignature) {
        @Override public String toString() { return "Response [redacted]"; }
    }
    record Decision(long userId, UUID subject, UUID registration, long clientVersion, long authenticator,
                    long keyVersion, Instant authenticatedAt, UUID attempt, String binding) {}
    record Device(String handle, Platform platform, String label, Instant createdAt, Instant lastUsedAt,
                  AuthenticatorStatus status, long version) {}

    Challenge enroll(Handoff flow);
    Device confirm(Handoff flow, Response response, Enrollment enrollment);
    Challenge authenticate(Handoff flow, String handle);
    /** SAS checks the client signature without consuming the user challenge. */
    void checkInstallation(Handoff flow, Response response);
    /** Recheck local trust and lock the owner in the caller's final grant transaction. */
    void lockForGrant(Handoff flow, Decision decision);
    /** Check the stored trust anchor against the currently approved local policy. */
    boolean trusted(long authenticator, UUID registration, String profile, String policyVersion);
    Decision verify(Handoff flow, Response response);

    // Management receives fresh server-side owner evidence. No caller-supplied user ID.
    List<Device> devices(PasswordPrincipal owner);
    void remove(PasswordPrincipal owner, String handle, long version);
    void reset(PasswordPrincipal owner);
}
