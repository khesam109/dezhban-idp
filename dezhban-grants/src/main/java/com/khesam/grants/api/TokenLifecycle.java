package com.khesam.grants.api;

import java.util.*;

/** Online reads require an independently verified JWT. No raw bearer crosses this boundary. */
public interface TokenLifecycle {
    record Issued(UUID grant, UUID registration, String client, long revision, String audience,
                  Set<String> scopes, GrantStore.Proof proof, Long deviceVersion, String redirect,
                  GrantStore.Access token, boolean consentValid, boolean familyValid, GrantStore.Binding binding) {
        public Issued { scopes = Set.copyOf(scopes); }
        @Override public String toString() { return "Issued[redacted]"; }
    }

    Optional<Issued> find(UUID jti);
    void revoke(Issued issued, UUID caller, long callerRevision);
}
