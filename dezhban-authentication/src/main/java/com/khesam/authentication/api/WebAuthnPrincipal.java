package com.khesam.authentication.api;

import java.time.Instant;
import java.util.UUID;

public record WebAuthnPrincipal(UUID subject, long userId, long authenticatorId, Instant authenticatedAt,
                                UUID attemptId, UUID correlationId) implements MobilePrincipal {
    @Override public AuthenticatorMethod method() { return AuthenticatorMethod.WEBAUTHN; }
}
