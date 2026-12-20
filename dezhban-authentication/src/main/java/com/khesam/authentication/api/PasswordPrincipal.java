package com.khesam.authentication.api;

import java.io.Serializable;
import java.security.Principal;
import java.time.Instant;
import java.util.UUID;

/** Only a verified mobile password can produce this evidence. Authorities remain separate. */
public record PasswordPrincipal(UUID subject, long userId, long authenticatorId, Instant authenticatedAt,
                                UUID attemptId, UUID correlationId) implements Principal, Serializable {
    @Override
    public String getName() {
        return subject.toString();
    }
}
