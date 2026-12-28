package com.khesam.grants.api;

import java.time.Instant;
import java.util.*;

/** The only writer for browser consent. A snapshot is evidence to compare, never a lock. */
public interface ConsentStore {
    record Pair(UUID subject, UUID registration) {}
    record Scope(long version, String description) {
        public Scope {
            if (version < 0 || description == null || description.isBlank()) throw new IllegalArgumentException();
        }
    }
    record Terms(long revision, String name, String audience, String notice, Map<String, Scope> requested) {
        public Terms {
            requested = Map.copyOf(requested);
            if (requested.size() > 32 || revision < 0 || name.isBlank() || audience.isBlank() || notice.isBlank())
                throw new IllegalArgumentException();
        }

        public boolean covers(Terms current) {
            return revision == current.revision && name.equals(current.name) && audience.equals(current.audience)
                    && notice.equals(current.notice) && requested.entrySet().containsAll(current.requested.entrySet());
        }
    }
    enum Outcome { APPROVED, DENIED, WITHDRAWN }
    record Snapshot(long version, UUID id, Outcome outcome, Terms terms, Set<String> selected,
                    Instant rememberUntil, boolean reusable, boolean connected) {
        public Snapshot { selected = Set.copyOf(selected); }
        public boolean covers(Terms current) {
            return reusable && outcome == Outcome.APPROVED && terms.covers(current)
                    && selected.containsAll(current.requested().keySet());
        }
    }
    record Request(Pair pair, UUID attempt, long version, Terms terms, Instant expires) {
        public Request {
            if (terms.requested().isEmpty()) throw new IllegalArgumentException();
        }
    }
    record Approval(Request request, Set<String> selected, boolean remember, UUID reuse) {
        public Approval {
            selected = Set.copyOf(selected);
            var requested = request.terms().requested().keySet();
            if (selected.isEmpty() || !requested.containsAll(selected)
                    || (reuse != null && (remember || !selected.equals(requested)))) throw new IllegalArgumentException();
        }
    }
    record Relationship(Pair pair, Snapshot latest, Set<String> outstanding, Instant renewalUntil) {
        public Relationship { outstanding = Set.copyOf(outstanding); }
    }

    /** Local lookup only, after lock acquisition. Never perform remote trust checks here. */
    @FunctionalInterface interface LocalCheck { boolean current(); }
    final class Stale extends RuntimeException {}

    Optional<Snapshot> latest(Pair pair);
    List<Relationship> relationships(UUID subject);
    void issue(Approval approval, GrantStore.Grant grant, String code, LocalCheck check);
    void deny(Request request, LocalCheck check);
    void disconnect(Pair pair, UUID attempt, long version, String notice);
}
