package com.khesam.identity.api;

/** Stable internal reasons. Do not expose account existence in public responses. */
public final class IdentityException extends RuntimeException {
    public enum Reason {
        NOT_FOUND, INVALID_IDENTITY, INVALID_CONTACT, MISSING_VERIFICATION,
        DUPLICATE_IDENTITY, DUPLICATE_CONTACT, STALE_VERSION, PRIMARY_MOBILE_REQUIRED
    }

    private final Reason reason;

    public IdentityException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
