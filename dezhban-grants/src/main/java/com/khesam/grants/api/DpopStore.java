package com.khesam.grants.api;

import java.time.Instant;
import java.util.*;
import java.util.function.BooleanSupplier;
import static com.khesam.grants.api.RefreshStore.*;

/** The protocol layer verifies proof signature, key ownership and request binding before any mutation. */
public interface DpopStore {
    record Mobile(UUID grant, Owner owner, String audience, GrantStore.Proof proof, long deviceVersion,
                  GrantStore.Binding binding, Set<String> scopes, Instant deadline) {
        public Mobile { scopes = Set.copyOf(scopes); }
        @Override public String toString() { return "Mobile[redacted]"; }
    }
    record Presentation(Mobile grant, int generation, boolean spent) {}

    boolean claim(String jkt, String proofDigest, Instant issued);
    Optional<Presentation> mobile(Owner owner, String secret);
    Optional<Issued> renew(Presentation original, String secret, Instant proofTime, GrantStore.Access candidate,
                           Successor next, BooleanSupplier current);
    void withdraw(Presentation original, String secret, Instant proofTime);
}
