package com.khesam.grants.data;

import com.khesam.grants.api.ConsentStore;
import com.khesam.grants.api.GrantStore;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.sql.*;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

@Repository
public class OracleConsentStore implements ConsentStore {
    private final NamedParameterJdbcTemplate jdbc;
    private final OracleGrantStore grants;
    private final String latest = sql("latest"), create = sql("create"), lock = sql("lock"), advance = sql("advance"),
            current = sql("current"), decision = sql("decision"), scope = sql("scope"),
            clients = sql("clients"), outstanding = sql("outstanding"), renewal = sql("renewal");

    public OracleConsentStore(NamedParameterJdbcTemplate jdbc, OracleGrantStore grants) throws IOException {
        this.jdbc = jdbc;
        this.grants = grants;
    }

    private static String sql(String name) throws IOException {
        return new ClassPathResource("grants/consent/" + name + ".sql").getContentAsString(UTF_8);
    }

    private static MapSqlParameterSource key(Pair pair) {
        return new MapSqlParameterSource("subject", pair.subject().toString())
                .addValue("client", pair.registration().toString());
    }

    @Override public Optional<Snapshot> latest(Pair pair) {
        return jdbc.query(latest, key(pair), this::read);
    }

    private Optional<Snapshot> read(ResultSet rs) throws SQLException {
        if (!rs.next()) return Optional.empty();
        long version = rs.getLong("VERSION");
        var id = UUID.fromString(rs.getString("ID"));
        var result = Outcome.valueOf(rs.getString("OUTCOME"));
        var until = rs.getObject("REMEMBER_UNTIL", OffsetDateTime.class);
        boolean reusable = rs.getInt("REUSABLE") == 1;
        boolean connected = rs.getInt("CONNECTED") == 1;
        long revision = rs.getLong("CLIENT_VERSION");
        String name = rs.getString("CLIENT_NAME"), audience = rs.getString("RESOURCE_AUDIENCE"),
                notice = rs.getString("NOTICE_VERSION");
        Map<String, Scope> requested = new HashMap<>();
        Set<String> selected = new HashSet<>();
        do {
            var code = rs.getString("SCOPE_CODE");
            if (code == null) continue;
            if (requested.put(code, new Scope(rs.getLong("SCOPE_VERSION"), rs.getString("DESCRIPTION"))) != null)
                throw new IllegalStateException("Duplicate consent evidence");
            if (rs.getInt("SELECTED") == 1) selected.add(code);
        } while (rs.next());
        if ((result == Outcome.WITHDRAWN) != requested.isEmpty() || (result == Outcome.APPROVED) == selected.isEmpty())
            throw new IllegalStateException("Incomplete consent evidence");
        return Optional.of(new Snapshot(version, id, result, new Terms(revision, name, audience, notice, requested),
                selected, until == null ? null : until.toInstant(), reusable, connected));
    }

    @Override public List<Relationship> relationships(UUID subject) {
        return jdbc.queryForList(clients, Map.of("subject", subject.toString()), String.class).stream()
                .map(id -> new Pair(subject, UUID.fromString(id)))
                .map(pair -> new Relationship(pair, latest(pair).orElseThrow(Stale::new),
                        new HashSet<>(jdbc.queryForList(outstanding, key(pair), String.class)),
                        Optional.ofNullable(jdbc.queryForObject(renewal, key(pair), OffsetDateTime.class))
                                .map(OffsetDateTime::toInstant).orElse(null))).toList();
    }

    private Snapshot acquire(Pair pair, long version) {
        var p = key(pair);
        if (version == 0) {
            // There is no row to lock yet. Only the unique insert winner may publish version one.
            try {
                jdbc.update(create, p);
                return null;
            } catch (DuplicateKeyException lost) {
                throw new Stale();
            }
        }
        if (jdbc.queryForList(lock, p, String.class).size() != 1) throw new Stale();
        // A separate statement sees commits that occurred during the lock wait.
        return latest(pair).orElseThrow(Stale::new);
    }

    private void validate(Request request, LocalCheck check) {
        var last = acquire(request.pair(), request.version());
        var terms = request.terms();
        var params = key(request.pair()).addValue("revision", terms.revision()).addValue("name", terms.name())
                .addValue("audience", terms.audience()).addValue("deadline", request.expires().atOffset(ZoneOffset.UTC));
        if ((last != null && last.version() != request.version()) || !check.current()
                || jdbc.queryForList(current, params, String.class).size() != 1) throw new Stale();
    }

    @Override @Transactional(timeout = 5)
    public void issue(Approval approval, GrantStore.Grant grant, String code, LocalCheck check) {
        var r = approval.request();
        if (!r.pair().equals(new Pair(grant.proof().subject(), grant.registration()))
                || !r.attempt().equals(grant.proof().attempt()) || !approval.selected().equals(grant.scopes())
                || grant.revision() != r.terms().revision() || !grant.audience().equals(r.terms().audience()))
            throw new Stale();
        validate(r, check);
        UUID id = approval.reuse();
        if (id == null) {
            id = append(r.pair(), r.attempt(), r.version(), r.terms(), Outcome.APPROVED, approval.selected(), approval.remember());
        } else {
            // Check database time after local revalidation. Reuse never extends the original deadline.
            var last = latest(r.pair()).orElseThrow(Stale::new);
            if (!id.equals(last.id()) || !last.covers(r.terms())) throw new Stale();
        }
        grants.issue(grant, code, id);
    }

    @Override @Transactional(timeout = 5)
    public void deny(Request r, LocalCheck check) {
        validate(r, check);
        append(r.pair(), r.attempt(), r.version(), r.terms(), Outcome.DENIED, Set.of(), false);
    }

    @Override @Transactional(timeout = 5)
    public void disconnect(Pair pair, UUID attempt, long version, String notice) {
        if (version <= 0) throw new Stale();
        var last = acquire(pair, version);
        if (!last.connected()) return;
        if (last.version() != version) throw new Stale();
        // Use the historical terms even after the registration has been disabled or retired.
        var t = last.terms();
        append(pair, attempt, version, new Terms(t.revision(), t.name(), t.audience(), notice, Map.of()),
                Outcome.WITHDRAWN, Set.of(), false);
    }

    private UUID append(Pair pair, UUID attempt, long version, Terms terms, Outcome outcome,
                        Set<String> selected, boolean remember) {
        var id = UUID.randomUUID();
        var p = key(pair).addValue("version", version).addValue("outcome", outcome.name())
                .addValue("attempt", attempt.toString()).addValue("revision", terms.revision())
                .addValue("remember", remember ? 1 : 0).addValue("name", terms.name())
                .addValue("audience", terms.audience()).addValue("notice", terms.notice()).addValue("id", id.toString());
        if (jdbc.update(advance, p) != 1 || jdbc.update(decision, p) != 1) throw new Stale();
        terms.requested().forEach((code, item) -> {
            p.addValue("scope", code).addValue("scopeVersion", item.version())
                    .addValue("description", item.description()).addValue("selected", selected.contains(code) ? 1 : 0);
            if (jdbc.update(scope, p) != 1) throw new Stale();
        });
        return id;
    }
}
