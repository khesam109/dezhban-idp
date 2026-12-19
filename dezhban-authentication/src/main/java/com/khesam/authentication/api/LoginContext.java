package com.khesam.authentication.api;

import java.util.Objects;
import java.util.UUID;

/** Server-created flow metadata. Never bind OAuth client IDs or source tags directly from a form. */
public record LoginContext(UUID correlationId, String oauthClientId, byte[] sourceTag) {
    public LoginContext {
        Objects.requireNonNull(correlationId);
        if (oauthClientId != null && (oauthClientId.isBlank() || oauthClientId.codePointCount(0, oauthClientId.length()) > 100
                || oauthClientId.codePoints().anyMatch(Character::isISOControl))) {
            throw new IllegalArgumentException("Invalid client identifier");
        }
        if (sourceTag != null && sourceTag.length != 32) throw new IllegalArgumentException("Invalid source tag");
        sourceTag = sourceTag == null ? null : sourceTag.clone();
    }

    @Override
    public byte[] sourceTag() {
        return sourceTag == null ? null : sourceTag.clone();
    }

    public static LoginContext direct() {
        return new LoginContext(UUID.randomUUID(), null, null);
    }
}
