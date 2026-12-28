package com.khesam.clients.api;

import com.khesam.access.api.EffectiveAccess;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** One usable registration revision. Resolve again before exchanging a code or renewing a grant. */
public record ClientPolicy(UUID id, String clientId, ClientCategory category, String audience,
                           Instant notBefore, long version, Set<String> redirects, Set<String> scopes, boolean nativeEnabled,
                           boolean consentRequired, String name, Map<String, Scope> catalog, RefreshPolicy refresh) {
    public record RefreshPolicy(int idleSeconds, int absoluteSeconds) {
        public RefreshPolicy {
            if (idleSeconds < 300 || idleSeconds > absoluteSeconds || absoluteSeconds > 3600)
                throw new IllegalArgumentException("Invalid refresh window");
        }
    }

    public ClientPolicy(UUID id, String clientId, ClientCategory category, String audience, Instant notBefore,
                        long version, Set<String> redirects, Set<String> scopes, boolean nativeEnabled,
                        boolean consentRequired, String name, Map<String, Scope> catalog) {
        this(id, clientId, category, audience, notBefore, version, redirects, scopes, nativeEnabled,
                consentRequired, name, catalog, null);
    }

    public record Scope(long version, String description) {}

    public ClientPolicy(UUID id, String clientId, ClientCategory category, String audience, Instant notBefore,
                        long version, Set<String> redirects, Set<String> scopes, boolean nativeEnabled) {
        this(id, clientId, category, audience, notBefore, version, redirects, scopes, nativeEnabled, false, clientId, Map.of());
    }

    public static final String NATIVE_GRANT = "urn:uuid:6acd1aa6-bdf2-4777-af31-26e7ac79cdf4";

    public ClientPolicy(UUID id, String clientId, ClientCategory category, String audience, Instant notBefore,
                        long version, Set<String> redirects, Set<String> scopes) {
        this(id, clientId, category, audience, notBefore, version, redirects, scopes, false);
    }

    public boolean permitsNative(Set<String> requested, EffectiveAccess user) {
        return !consentRequired && nativeEnabled && category == ClientCategory.FIRST_PARTY_MOBILE && permitsScopes(requested)
                && user != null && user.eligibleScopes().containsAll(requested);
    }

    public ClientPolicy {
        catalog = Map.copyOf(catalog);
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
