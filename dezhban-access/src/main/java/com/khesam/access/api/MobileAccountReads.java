package com.khesam.access.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Narrow support projection. No password, contact, profile or authenticator data crosses this boundary. */
public interface MobileAccountReads {
    String SCOPE = "dezhban.accounts.read";

    record Operator(long userId, UUID subject, Instant authenticatedAt, UUID registration, String client,
                    long version, UUID grant, UUID jti, boolean readScope) {}
    record Role(String code, String status, String assignmentId) {}
    record Account(UUID subject, boolean enabled, List<Role> roles) {
        public Account { roles = List.copyOf(roles); }
    }
    enum Outcome { ALLOWED, NOT_FOUND, DENIED }
    record Decision(Outcome outcome, Account account, Long version) {
        public Decision {
            if ((outcome == Outcome.ALLOWED) != (account != null) || (account == null) != (version == null))
                throw new IllegalArgumentException();
        }
    }

    Decision lookup(Operator actor, UUID target);
    void record(UUID id, Operator actor, UUID target, Outcome outcome);
}
