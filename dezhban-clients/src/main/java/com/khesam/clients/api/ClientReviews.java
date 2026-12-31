package com.khesam.clients.api;

import com.khesam.access.api.AccountChanges.Actor;

import java.time.Instant;
import java.util.*;

/** Panel contract. Credentials and reviewer metadata stay outside this API. */
public interface ClientReviews {
    String SCOPE = "dezhban.clients.manage";
    String PERMISSION = "OAUTH_CLIENT_MANAGE";

    enum Action {
        CREATE("ONBOARDING"), REPLACE("CONFIG_REVIEW"), ROTATE("CREDENTIAL_ROTATION"),
        DISABLE("SECURITY_INCIDENT"), REACTIVATE("RECOVERY"), RETIRE("DECOMMISSION");

        public final String reason;
        Action(String reason) { this.reason = reason; }
        public boolean full() { return this == CREATE || this == REPLACE || this == REACTIVATE; }
    }

    record Boundary(String manager, Set<String> protectedIds) {
        public Boundary {
            protectedIds = Set.copyOf(protectedIds);
            if (manager == null || !manager.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,99}") || protectedIds.contains(manager))
                throw new IllegalArgumentException("Dedicated management client required");
        }
    }

    record Profile(String name, ClientCategory category, String audience, String method, Boolean consent,
                   Integer codeSeconds, int tokenSeconds, String format, Set<String> redirects, Set<String> scopes) {
        public Profile {
            redirects = Set.copyOf(redirects);
            scopes = Set.copyOf(scopes);
        }
        public boolean confidential() { return "client_secret_basic".equals(method); }
        public boolean machine() { return category == ClientCategory.APPLICATION_PROVIDER; }
        public String grant() { return machine() ? "client_credentials" : "authorization_code"; }
    }

    record Command(UUID command, UUID target, String clientId, long version, Action action,
                   Profile profile, Instant secretExpiresAt) {
        public Command {
            if (command == null || action == null || clientId == null || !clientId.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
                    || version < 0 || version == Long.MAX_VALUE || (action == Action.CREATE) != (target == null)
                    || (action == Action.CREATE) != (version == 0) || action.full() != (profile != null)
                    || (secretExpiresAt != null && secretExpiresAt.getNano() % 1000 != 0))
                throw new IllegalArgumentException("Invalid client command");
            boolean issue = action == Action.ROTATE || ((action == Action.CREATE || action == Action.REACTIVATE)
                    && profile.confidential());
            if (issue != (secretExpiresAt != null)) throw new IllegalArgumentException("Unexpected credential settings");
        }
    }

    record Snapshot(UUID id, String clientId, String version, String status, Profile profile,
                    Set<String> unavailableScopes, Instant secretExpiresAt, Instant notBefore) {
        public Snapshot { unavailableScopes = Set.copyOf(unavailableScopes); }
    }

    record Ticket(UUID id, UUID registration, String digest, Instant expiresAt, String outcome,
                  String reason, String resultVersion, String resultStatus) {}

    class Conflict extends RuntimeException {}
    class Protected extends RuntimeException {}
    class Missing extends RuntimeException {}

    Snapshot lookup(Boundary boundary, UUID id);
    Ticket submit(Boundary boundary, Actor actor, Command command);
    Ticket status(Actor actor, UUID request);
    Optional<Ticket> retry(Actor actor, Command command);
}
