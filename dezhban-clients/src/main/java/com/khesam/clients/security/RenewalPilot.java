package com.khesam.clients.security;

import com.khesam.clients.api.ClientPolicy.RefreshPolicy;
import com.khesam.clients.domain.Registration;

/** One explicitly named backend. Draining stops new issuance while retaining client authentication for revocation. */
public record RenewalPilot(String clientId, boolean issuing) {
    public static final String NOTICE = "renewal-v1";
    public static final RefreshPolicy LIMITS = new RefreshPolicy(900, 3600);

    public RenewalPilot {
        if (clientId == null || clientId.isBlank() || clientId.length() > 100)
            throw new IllegalArgumentException("Expected one refresh pilot client ID");
    }

    boolean admits(Registration row) {
        // Registration.usableAt has already enforced Sokan, Basic and the exact grant set.
        return clientId.equals(row.clientId()) && Boolean.TRUE.equals(row.consent()) && LIMITS.equals(row.refresh());
    }
}
