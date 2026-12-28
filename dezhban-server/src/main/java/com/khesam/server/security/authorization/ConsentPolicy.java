package com.khesam.server.security.authorization;

import com.khesam.clients.api.*;
import com.khesam.clients.security.RenewalPilot;
import com.khesam.grants.api.ConsentStore.*;
import java.util.*;

final class ConsentPolicy {
    static final String NOTICE = "delegation-v1";
    private final Set<String> reviewed;

    ConsentPolicy(Set<String> reviewed) { this.reviewed = Set.copyOf(reviewed); }

    Terms terms(ClientPolicy client, Set<String> requested) {
        if (!client.consentRequired() || client.nativeEnabled() || requested.isEmpty()
                || !client.scopes().containsAll(requested)
                || (client.category() != ClientCategory.FIRST_PARTY_MOBILE && client.category() != ClientCategory.SOKAN))
            throw new Stale();
        Map<String, Scope> items = new HashMap<>();
        for (String code : requested) {
            var item = client.catalog().get(code);
            if (item == null) throw new Stale();
            items.put(code, new Scope(item.version(), item.description()));
        }
        // The notice is immutable evidence of both durations even if the registration is later replaced.
        if (client.refresh() != null && (client.category() != ClientCategory.SOKAN
                || !RenewalPilot.LIMITS.equals(client.refresh()))) throw new Stale();
        return new Terms(client.version(), client.name(), client.audience(),
                client.refresh() == null ? NOTICE : RenewalPilot.NOTICE, items);
    }

    boolean remember(ClientPolicy client, Set<String> requested) {
        // Evaluate the whole request, even if the customer later deselects a write scope.
        return client.consentRequired() && !client.nativeEnabled() && client.category() == ClientCategory.FIRST_PARTY_MOBILE
                && !requested.isEmpty() && !requested.contains("transfers.write") && reviewed.containsAll(requested);
    }

    boolean reusable(ClientPolicy client, Snapshot last, Terms terms) {
        return last != null && remember(client, terms.requested().keySet()) && last.covers(terms);
    }
}
