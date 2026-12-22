package com.khesam.authentication.api;

import java.io.Serializable;
import java.security.Principal;
import java.time.Instant;
import java.util.UUID;

/** The browser stores proof of one factor, never a credential or a role. */
public sealed interface MobilePrincipal extends Principal, Serializable permits PasswordPrincipal, WebAuthnPrincipal {
    UUID subject();
    long userId();
    long authenticatorId();
    Instant authenticatedAt();
    UUID attemptId();
    UUID correlationId();
    AuthenticatorMethod method();

    @Override default String getName() { return subject().toString(); }
}
