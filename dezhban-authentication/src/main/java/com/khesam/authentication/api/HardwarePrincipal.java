package com.khesam.authentication.api;

import java.time.Instant;
import java.util.UUID;

public record HardwarePrincipal(UUID subject, long userId, long authenticatorId, Instant authenticatedAt,
                                UUID attemptId, UUID correlationId) implements BrowserPrincipal {
    @Override public AuthenticatorMethod method() { return AuthenticatorMethod.HARDWARE_TOKEN; }
}
