package com.khesam.authentication.api;

/** Internal failure categories. Never expose credential or account existence in login responses. */
public final class AuthenticatorException extends RuntimeException {
    public enum Reason {
        NOT_FOUND, METHOD_NOT_ALLOWED, PASSWORD_ALREADY_REGISTERED, STALE_VERSION,
        INVALID_TRANSITION, INVALID_CREDENTIAL
    }

    private final Reason reason;

    public AuthenticatorException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
