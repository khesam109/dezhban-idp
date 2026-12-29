package com.khesam.access.api;

import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.access.api.AccountChanges.Outcome;

import java.time.Instant;
import java.util.*;

public interface RoleChanges {
    String SCOPE = "dezhban.roles.manage";
    String PERMISSION = "MOBILE_ROLE_MANAGE";

    enum Action { GRANT, REVOKE }
    enum Reason { ACCESS_APPROVED, ACCESS_REMOVED, SECURITY_REVIEW }
    enum Mode { MANAGE, REVOKE_ONLY }

    record Command(UUID id, UUID target, long expectedVersion, String role, Action action,
                   Reason reason, Long expectedAssignment) {
        public Command {
            if (id == null || target == null || expectedVersion < 0 || role == null
                    || !role.matches("[A-Z][A-Z0-9_]{0,127}") || action == null || reason == null
                    || (action == Action.GRANT) != (reason == Reason.ACCESS_APPROVED)
                    || (action == Action.REVOKE) != (expectedAssignment != null)
                    || (expectedAssignment != null && expectedAssignment <= 0))
                throw new IllegalArgumentException("Invalid role command");
        }
    }

    record Mutation(Outcome outcome, Long assignment, Long approvedVersion, Mode mode) {}
    record Receipt(UUID id, Outcome outcome, Long version, Long assignment) {}
    record Recorded(Command command, Receipt receipt) {}

    Optional<Recorded> find(Actor actor, UUID command);
    Mutation apply(Actor actor, Command command);
    void record(Actor actor, Command command, Receipt result, Instant cutoff, Mutation mutation);
}
