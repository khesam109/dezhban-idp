package com.khesam.clients.api;

import com.khesam.access.api.EffectiveAccess;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** One usable registration revision. Resolve again before exchanging a code or renewing a grant. */
public record ClientPolicy(UUID id, String clientId, ClientCategory category, String audience,
                           Instant notBefore, long version, Set<String> redirects, Set<String> scopes) {
    public ClientPolicy {
        redirects = Set.copyOf(redirects);
        scopes = Set.copyOf(scopes);
    }

    /** The caller must first validate the account and its current factor evidence. */
    public enum Proof { MOBILE_PASSWORD, MOBILE_WEBAUTHN, SOKAN_HARDWARE }

    public boolean permitsDelegation(Proof proof, String redirect, Set<String> requested, EffectiveAccess user) {
        boolean appropriate = switch (category) {
            case FIRST_PARTY_MOBILE -> proof == Proof.MOBILE_PASSWORD || proof == Proof.MOBILE_WEBAUTHN;
            case SOKAN -> proof == Proof.SOKAN_HARDWARE;
            case APPLICATION_PROVIDER, THIRD_PARTY_MOBILE -> false;
        };
        return appropriate && redirect != null && redirects.contains(redirect)
                && permitsScopes(requested) && user != null && user.eligibleScopes().containsAll(requested);
    }

    /** Scope ceiling only. The token endpoint must authenticate this confidential client separately. */
    public boolean permitsMachineScopes(Set<String> requested) {
        return category == ClientCategory.APPLICATION_PROVIDER && permitsScopes(requested);
    }

    private boolean permitsScopes(Set<String> requested) {
        return requested != null && !requested.isEmpty()
                && requested.stream().allMatch(scope -> scope != null && scopes.contains(scope));
    }

    public boolean acceptsEvidenceAt(Instant issuedAt) {
        return issuedAt != null && (notBefore == null || !issuedAt.isBefore(notBefore));
    }
}
