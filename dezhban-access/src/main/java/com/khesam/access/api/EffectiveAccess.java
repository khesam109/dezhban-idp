package com.khesam.access.api;

import java.util.Set;

/** For one decision only. The scope ceiling does not represent consent or an issued grant. */
public record EffectiveAccess(Set<String> permissions, Set<String> eligibleScopes) {
    public static final EffectiveAccess NONE = new EffectiveAccess(Set.of(), Set.of());

    public EffectiveAccess {
        permissions = Set.copyOf(permissions);
        eligibleScopes = Set.copyOf(eligibleScopes);
    }
}
