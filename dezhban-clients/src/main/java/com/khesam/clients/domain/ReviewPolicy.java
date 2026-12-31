package com.khesam.clients.domain;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientReviews.*;

import java.time.Instant;
import java.util.Set;

import static com.khesam.clients.api.ClientReviews.Action.*;

/** The same restrictions apply before submission and again under the publisher's lock. */
public final class ReviewPolicy {
    private ReviewPolicy() {}

    public static void allowed(Boundary boundary, String id, Profile profile, Set<String> grants) {
        if (id.startsWith("rs-") || id.equals(boundary.manager()) || boundary.protectedIds().contains(id)
                || profile.category() == ClientCategory.THIRD_PARTY_MOBILE
                || !grants.equals(Set.of(profile.grant()))
                || profile.audience().equals("urn:dezhban:admin")
                || profile.scopes().stream().anyMatch(s -> s.startsWith("dezhban."))
                || !"self-contained".equals(profile.format()) || profile.tokenSeconds() > 300
                || !(profile.category() == ClientCategory.FIRST_PARTY_MOBILE
                    ? "none".equals(profile.method()) : profile.confidential()))
            throw new Protected();
    }

    public static void validate(Boundary boundary, Command input, Snapshot current, Instant now) {
        var action = input.action();
        var proposed = input.profile();
        if (input.secretExpiresAt() != null && !input.secretExpiresAt().isAfter(now)) throw new Conflict();
        if (action != CREATE) {
            if (current == null || !current.id().equals(input.target()) || !current.clientId().equals(input.clientId())
                    || !current.version().equals(Long.toString(input.version())) || current.status().equals("RETIRED"))
                throw new Conflict();
            var old = current.profile();
            allowed(boundary, current.clientId(), old, Set.of(old.grant()));
            if (action != RETIRE && (action == REACTIVATE) != current.status().equals("DISABLED")) throw new Conflict();
            if (action == ROTATE && (!old.confidential() || !current.unavailableScopes().isEmpty())) throw new Conflict();
            if (action == REPLACE && (old.equals(proposed) || old.confidential()
                    && (current.secretExpiresAt() == null || !current.secretExpiresAt().isAfter(now)))) throw new Conflict();
            if (proposed != null && (old.category() != proposed.category() || !old.method().equals(proposed.method())
                    || !old.audience().equals(proposed.audience()))) throw new Protected();
        }
        if (proposed == null) return;
        allowed(boundary, input.clientId(), proposed, Set.of(proposed.grant()));
        // Oracle 19c accepts at most 1,000 expressions in a scalar IN list.
        if (proposed.scopes().size() > 1000 || proposed.name().isBlank() || proposed.name().length() > 200 || proposed.name().chars().anyMatch(Character::isISOControl)
                || !proposed.audience().matches("[!-~]{1,255}") || proposed.tokenSeconds() < 1
                || proposed.scopes().isEmpty() || proposed.scopes().stream().anyMatch(s -> !s.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"))
                || proposed.redirects().stream().anyMatch(uri -> !Registration.validCallback(uri)))
            throw new IllegalArgumentException("Invalid configuration");
        if (proposed.machine()) {
            if (proposed.consent() != null || proposed.codeSeconds() != null || !proposed.redirects().isEmpty())
                throw new IllegalArgumentException("Unexpected browser settings");
        } else if (proposed.consent() == null || proposed.codeSeconds() == null || proposed.codeSeconds() < 1
                || proposed.codeSeconds() > 300 || proposed.redirects().isEmpty())
            throw new IllegalArgumentException("Missing browser settings");
    }
}
