package com.khesam.authentication.api;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** The HTTP adapter constructs the context and binding independently of the signed response. */
public interface HardwareTokens {
    enum Format { RAW_RSA, CMS_DETACHED, CMS_ATTACHED }
    enum Scheme { PSS_SHA256, PKCS1_SHA256 }
    record Challenge(String id, Instant expiresAt, Format format, Scheme scheme, String message) {}
    record Submission(String id, String format, String certificateSha256, String signature) {
        @Override public String toString() { return "Hardware submission [redacted]"; }
    }

    Challenge issue(UUID flow, byte[] binding);
    HardwarePrincipal verify(LoginContext context, byte[] binding, Submission response);
    boolean current(HardwarePrincipal proof);
    /** Distinguish an unavailable status service from a definitive denial during introspection. */
    boolean currentForIntrospection(HardwarePrincipal proof);

    /** A renewal must recheck this exclusive deadline after any Oracle lock wait. */
    Optional<Instant> trustedUntil(HardwarePrincipal proof);
}
