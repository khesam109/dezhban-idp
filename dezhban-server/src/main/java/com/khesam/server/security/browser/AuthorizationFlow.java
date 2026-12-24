package com.khesam.server.security.browser;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** The only part of the validated request needed after the lab leaves the authorization chain. */
public record AuthorizationFlow(UUID registration, String clientId, long revision, ClientCategory category,
                                String redirect, Set<String> scopes, Instant started, Instant expires) {
    public AuthorizationFlow {
        scopes = Set.copyOf(scopes);
    }

    public boolean sokan() { return category == ClientCategory.SOKAN; }

    public boolean current(ClientPolicy policy, Instant now) {
        return !now.isBefore(started) && now.isBefore(expires) && policy.id().equals(registration)
                && clientId.equals(policy.clientId()) && policy.version() == revision && policy.category() == category
                && policy.acceptsEvidenceAt(started) && policy.redirects().contains(redirect)
                && !scopes.isEmpty() && policy.scopes().containsAll(scopes);
    }

    @Override public String toString() { return "AuthorizationFlow[redacted]"; }
}
