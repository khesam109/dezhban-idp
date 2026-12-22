package com.khesam.authentication.api;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/** Trusted browser bindings are supplied by the server, never deserialized from a request body. */
public interface WebAuthn {
    record Options(String id, byte[] challenge, String rpId, byte[] userHandle, byte[] allowId) {}
    record Creation(String id, String rawId, String clientData, String attestation, String attachment) {}
    record Assertion(String id, String rawId, String clientData, String authData, String signature,
                     String userHandle, String attachment) {}
    record Candidate(Options confirmation, byte[] attestation, byte[] clientData, Instant expiresAt) {}
    record Device(long id, String label, Instant created, Instant lastUsed, AuthenticatorStatus status) {}

    /** A competing tab, expired proof and invalid authenticator all get the same browser denial. */
    final class Denied extends RuntimeException {}

    Options beginRegistration(MobilePrincipal owner, byte[] binding);
    Candidate verifyRegistration(MobilePrincipal owner, byte[] binding, Creation response);
    void confirm(MobilePrincipal owner, byte[] binding, Candidate candidate, Assertion assertion,
                          BooleanSupplier sessionActive);
    List<Device> devices(MobilePrincipal owner);
    void revoke(MobilePrincipal owner, long id);
    Options beginLogin(UUID correlation, byte[] binding);
    WebAuthnPrincipal login(LoginContext context, byte[] binding, Assertion assertion);
    boolean trusted(long id);

    static byte[] handle(UUID subject) {
        return ByteBuffer.allocate(16).putLong(subject.getMostSignificantBits())
                .putLong(subject.getLeastSignificantBits()).array();
    }
}
