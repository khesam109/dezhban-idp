package com.khesam.access.api;

import java.time.Instant;
import java.util.*;

public interface AccountChanges {
    String SCOPE = "dezhban.accounts.control";
    String PERMISSION = "MOBILE_ACCOUNT_CONTROL";

    enum Action { SUSPEND, RESTORE }
    enum Reason { CUSTOMER_REQUEST, SECURITY_REVIEW, REVIEW_CLEARED }
    enum Outcome { APPLIED, CONFLICT, NOT_FOUND, DENIED }

    record Command(UUID id, UUID target, long expectedVersion, Action action, Reason reason) {
        public Command {
            if (id == null || target == null || expectedVersion < 0 || action == null || reason == null
                    || (action == Action.RESTORE) != (reason == Reason.REVIEW_CLEARED))
                throw new IllegalArgumentException("Invalid control request");
        }
    }

    record Actor(UUID subject, Instant authenticatedAt, UUID registration, String client,
                 long revision, UUID grant, UUID jti) {}
    record Receipt(UUID id, Outcome outcome, Long version) {}
    record Recorded(Command command, Receipt receipt) {}

    Optional<Recorded> find(Actor actor, UUID command);
    boolean suspended(UUID target, long version, Instant cutoff);
    void record(Actor actor, Command command, Receipt result, Instant cutoff);
}
