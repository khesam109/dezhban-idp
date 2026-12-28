package com.khesam.server.security.browser;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** The server-side continuation. Only the issuing profile keeps a client return binding. */
public record AuthorizationFlow(UUID registration, String clientId, long revision, ClientCategory category,
                                String redirect, Set<String> scopes, Instant started, Instant expires,
                                ReturnBinding binding, boolean reused) {
    public boolean enrolling() { return binding != null && binding.enrollment() != null; }

    public record ReturnBinding(String state, String challenge, UUID enrollment) {
        public ReturnBinding(String state, String challenge) { this(state, challenge, null); }
        @Override public String toString() { return "ReturnBinding[redacted]"; }
    }

    public AuthorizationFlow(UUID registration, String clientId, long revision, ClientCategory category,
                             String redirect, Set<String> scopes, Instant started, Instant expires) {
        this(registration, clientId, revision, category, redirect, scopes, started, expires, null, false);
    }

    public AuthorizationFlow narrow(Set<String> selected) {
        if (selected.isEmpty() || !scopes.containsAll(selected)) throw new IllegalArgumentException();
        return new AuthorizationFlow(registration, clientId, revision, category, redirect, selected, started, expires, binding, reused);
    }

    AuthorizationFlow reuse() {
        return new AuthorizationFlow(registration, clientId, revision, category, redirect, scopes, started, expires, binding, true);
    }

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
