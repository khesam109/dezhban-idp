package com.khesam.clients.security;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.domain.Registration;

/** Only the reviewed public registration revision and one authenticated API participate. */
public record AndroidPilot(String clientId, long revision, String apiId, boolean issuing) {
    public AndroidPilot {
        if (clientId == null || !clientId.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,99}") || revision < 1
                || apiId == null || !apiId.matches("rs-[A-Za-z0-9._-]{1,97}"))
            throw new IllegalArgumentException("Invalid Android pilot");
    }

    boolean admits(Registration row) {
        return row.category() == ClientCategory.FIRST_PARTY_MOBILE && row.refresh() != null
                && row.clientId().equals(clientId) && row.version() == revision;
    }
}
