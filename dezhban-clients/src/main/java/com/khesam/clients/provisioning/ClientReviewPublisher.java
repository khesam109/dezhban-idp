package com.khesam.clients.provisioning;

import com.khesam.clients.api.ClientReviews.*;
import com.khesam.clients.data.JdbcClientReviews;
import com.khesam.clients.data.JdbcClientReviews.Saved;
import com.khesam.clients.domain.ReviewPolicy;
import com.khesam.clients.domain.ReviewRequest;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import javax.sql.DataSource;
import java.io.IOException;
import java.security.SecureRandom;
import java.sql.Types;
import java.time.*;
import java.util.*;
import java.util.function.Supplier;

import static com.khesam.clients.api.ClientReviews.Action.*;
import static com.khesam.clients.data.JdbcClientReviews.sql;

/** Offline only. Neither external system is called while a database row is locked. */
public final class ClientReviewPublisher {
    /** The trusted integration authenticates a distinct human reviewer and binds their
     * independent decision to the exact digest displayed by the review tool. */
    public interface Authority {
        Approval requireDecision(UUID request);
    }
    public record Approval(UUID request, String digest, UUID reviewerSubject, String changeRef,
                           boolean approved, boolean consentExemption, Instant validUntil) {
        public Approval {
            Objects.requireNonNull(reviewerSubject);
            Objects.requireNonNull(validUntil);
            reference(changeRef);
        }
    }

    /** Durable idempotency by request ID is mandatory for staging, release and cancellation.
     * Release only to the independently verified owner of the registration. */
    public interface Secrets {
        Staged stage(UUID request, UUID registration, Instant expiry, Supplier<String> generate);
        void release(UUID request, UUID registration, String reference);
        void cancel(UUID request);
    }

    public record Staged(String reference, String secret) {
        public Staged {
            ClientReviewPublisher.reference(reference);
            if (secret == null || !secret.matches("[A-Za-z0-9_-]{43}"))
                throw new IllegalArgumentException("Invalid staged credential");
        }
        @Override public String toString() { return "Staged[redacted]"; }
    }

    public record Review(ReviewRequest request, Snapshot current, Ticket ticket) {}
    private record Credential(String reference, String verifier) {
        @Override public String toString() { return "Credential[redacted]"; }
    }

    private final NamedParameterJdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final JdbcClientReviews requests;
    private final ClientPublisher publisher;
    private final Boundary boundary;
    private final Authority authority;
    private final Secrets secrets;
    private final SecureRandom random = new SecureRandom();

    public ClientReviewPublisher(DataSource operator, Clock clock, Boundary boundary, Authority authority,
                                 Secrets secrets) throws IOException {
        jdbc = new NamedParameterJdbcTemplate(operator);
        tx = new TransactionTemplate(new JdbcTransactionManager(operator));
        requests = new JdbcClientReviews(jdbc);
        publisher = new ClientPublisher(jdbc, tx, clock);
        this.boundary = Objects.requireNonNull(boundary);
        this.authority = Objects.requireNonNull(authority);
        this.secrets = Objects.requireNonNull(secrets);
    }

    private static void reference(String value) {
        if (value == null || !value.matches("[A-Za-z0-9._-]{1,128}"))
            throw new IllegalArgumentException("Opaque reference required");
    }

    public Review inspect(UUID id) {
        var saved = requests.read(id);
        var input = saved.request().input();
        var current = input.target() == null ? null : requests.lookup(boundary, input.target());
        return new Review(saved.request(), current, saved.ticket());
    }

    public Ticket decide(UUID id) {
        // A caller-owned transaction could release a credential before its registration commits.
        if (TransactionSynchronizationManager.isActualTransactionActive())
            throw new IllegalStateException("Publisher must own the outer transaction");
        var saved = requests.read(id);
        var request = saved.request();
        if (!boundary.manager().equals(request.actor().client())) throw new Protected();
        var approval = authority.requireDecision(id);
        if (approval == null || !requests.now().isBefore(approval.validUntil())
                || !id.equals(approval.request()) || !request.digest().equals(approval.digest())
                || request.actor().subject().equals(approval.reviewerSubject())) throw new Protected();
        // An apparent expiry can race with a publication that has inserted its receipt
        // but has not committed. Serialize on the request before cancelling a staged version.
        if (!pending(saved) && !"EXPIRED".equals(saved.ticket().outcome()))
            return reconcile(saved.ticket(), request, approval);

        Credential credential = null;
        if (pending(saved) && approval.approved() && request.input().secretExpiresAt() != null
                && request.input().secretExpiresAt().isAfter(requests.now()) && eligible(id)) {
            var staged = secrets.stage(id, request.registration(), request.input().secretExpiresAt(), () -> {
                byte[] bytes = new byte[32];
                random.nextBytes(bytes);
                return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
            });
            credential = new Credential(staged.reference(), "{bcrypt}" + new BCryptPasswordEncoder(12).encode(staged.secret()));
        }
        var generation = credential;
        Ticket result;
        try {
            result = tx.execute(status -> apply(id, approval, generation));
        } catch (DuplicateKeyException collision) {
            // Different requests can race for a new public ID. Roll back the failed stage
            // first. Never convert an unrelated constraint failure into a business refusal.
            if (request.input().action() != CREATE || !requests.exists(request.registration(), request.input().clientId()))
                throw collision;
            result = tx.execute(status -> apply(id, approval, generation));
        }
        return reconcile(result, request, approval);
    }

    private Ticket reconcile(Ticket ticket, ReviewRequest request, Approval approval) {
        if (request.input().secretExpiresAt() == null) return ticket;
        if (ticket.outcome().equals("APPLIED")) {
            if (!approval.approved() || !requests.now().isBefore(approval.validUntil())) throw new Protected();
            // A retry after a delivery outage must never deliver a superseded credential.
            var live = requests.lookup(boundary, ticket.registration());
            if (ticket.resultVersion().equals(live.version()) && "ACTIVE".equals(live.status())
                    && live.secretExpiresAt().isAfter(requests.now())) {
                String ref = jdbc.queryForObject(sql("credential"), Map.of("id", ticket.id().toString(),
                        "reviewer", approval.reviewerSubject().toString(), "reference", approval.changeRef()), String.class);
                secrets.release(ticket.id(), ticket.registration(), ref);
            }
        } else if (!ticket.outcome().equals("PENDING")) {
            secrets.cancel(ticket.id());
        }
        return ticket;
    }

    private static boolean pending(Saved saved) { return saved.ticket().outcome().equals("PENDING"); }
    private static Map<String,String> key(UUID id) { return Map.of("id", id.toString()); }
    private boolean eligible(UUID id) {
        return jdbc.queryForObject(sql("authority"), key(id), Integer.class) == 1;
    }

    private Ticket apply(UUID id, Approval approval, Credential credential) {
        jdbc.queryForObject(sql("lock"), key(id), String.class);
        var saved = requests.read(id);
        var request = saved.request();
        if (!request.digest().equals(approval.digest())) throw new Conflict();
        if (!pending(saved)) return saved.ticket();
        if (!requests.now().isBefore(approval.validUntil())) throw new Protected();
        if (!approval.approved()) return record(request, approval, "REJECTED", "DECLINED", null);
        var input = request.input();
        Snapshot current = null;
        if (input.target() != null)
            jdbc.queryForObject(sql("lock-target"), key(input.target()), String.class);
        if (!eligible(id)) return record(request, approval, "REJECTED", "AUTHORITY_LOST", null);
        try {
            if (input.target() == null) {
                if (requests.exists(request.registration(), input.clientId())) throw new Conflict();
            } else {
                current = requests.lookup(boundary, input.target());
            }
            ReviewPolicy.validate(boundary, input, current, requests.now());
            if (!requests.versions(input.profile()).equals(request.versions())) throw new Conflict();
        } catch (Conflict | Protected | Missing stale) {
            return record(request, approval, "CONFLICT", "STALE", null);
        }
        if (input.profile() != null && Boolean.FALSE.equals(input.profile().consent()) && !approval.consentExemption())
            return record(request, approval, "REJECTED", "DECLINED", null);
        if (input.action() == DISABLE || input.action() == RETIRE) {
            publisher.withdraw(input.target(), input.version(), input.action() == DISABLE
                    ? ClientPublisher.Withdrawal.DISABLED : ClientPublisher.Withdrawal.RETIRED);
        } else {
            var profile = input.action() == ROTATE ? current.profile() : input.profile();
            String verifier = null;
            Instant expiry = input.secretExpiresAt();
            if (input.action() == REPLACE && profile.confidential()) {
                verifier = jdbc.queryForObject(sql("verifier"), key(input.target()), String.class);
                expiry = current.secretExpiresAt();
            } else if (profile.confidential()) {
                if (credential == null) throw new Conflict();
                verifier = credential.verifier();
            }
            publisher.publish(new ClientPublisher.Publication(request.registration(), input.version(), input.clientId(),
                    profile.name(), profile.category(), profile.audience(), profile.method(), verifier,
                    expiry == null ? null : expiry.atOffset(ZoneOffset.UTC), profile.consent(), profile.codeSeconds(),
                    profile.tokenSeconds(), profile.format(), profile.redirects(), profile.scopes()));
        }
        if (!eligible(id) || !requests.versions(input.profile()).equals(request.versions()))
            throw new Conflict();
        return record(request, approval, "APPLIED", "APPROVED", credential);
    }

    private Ticket record(ReviewRequest request, Approval approval, String outcome, String reason, Credential credential) {
        var params = new MapSqlParameterSource("id", request.id().toString())
                .addValue("digest", HexFormat.of().parseHex(approval.digest()), Types.VARBINARY)
                .addValue("validUntil", approval.validUntil().atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("reviewer", approval.reviewerSubject().toString()).addValue("reference", approval.changeRef())
                .addValue("outcome", outcome).addValue("reason", reason)
                .addValue("credential", credential == null ? null : credential.reference(), Types.VARCHAR);
        if (jdbc.update(sql("decision"), params) != 1) throw new Conflict();
        return requests.read(request.id()).ticket();
    }
}
