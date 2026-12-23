package com.khesam.access.api;

import java.time.Instant;
import java.util.UUID;

/** Evaluate a trusted account proof after the caller validates its authentication method and lifetime. */
public interface AccessPolicy {
    EffectiveAccess evaluate(long userId, UUID subject, Instant authenticatedAt);
}
