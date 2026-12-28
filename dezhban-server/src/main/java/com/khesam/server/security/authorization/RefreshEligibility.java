package com.khesam.server.security.authorization;

import com.khesam.access.api.AccessPolicy;
import com.khesam.clients.api.*;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.RefreshStore;
import org.springframework.stereotype.Component;

/** Local checks only. The caller must complete external certificate validation before locking. */
@Component
public final class RefreshEligibility implements RefreshStore.LocalCheck {
    private final ClientRegistry clients;
    private final AccessPolicy access;

    public RefreshEligibility(ClientRegistry clients, AccessPolicy access) {
        this.clients = clients;
        this.access = access;
    }

    @Override public boolean permits(GrantStore.Grant grant) {
        var proof = grant.proof();
        if (!"HARDWARE_TOKEN".equals(proof.method())) return false;
        var client = clients.active(grant.client()).orElse(null);
        // A refresh cannot silently pick up new terms, resources or broader permissions.
        return client != null && client.category() == ClientCategory.SOKAN && client.refresh() != null
                && client.id().equals(grant.registration()) && client.version() == grant.revision()
                && client.audience().equals(grant.audience()) && client.acceptsEvidenceAt(proof.authenticatedAt())
                && client.permitsDelegation(ClientPolicy.Proof.SOKAN_HARDWARE, grant.redirect(), grant.scopes(),
                    access.evaluate(proof.user(), proof.subject(), proof.authenticatedAt()));
    }
}
