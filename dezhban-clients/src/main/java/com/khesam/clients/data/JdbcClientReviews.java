package com.khesam.clients.data;

import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientReviews;
import com.khesam.clients.domain.ReviewPolicy;
import com.khesam.clients.domain.ReviewRequest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Repository
public class JdbcClientReviews implements ClientReviews {
    private final NamedParameterJdbcTemplate jdbc;
    public record Saved(ReviewRequest request, Ticket ticket) {}

    public JdbcClientReviews(NamedParameterJdbcTemplate jdbc) { this.jdbc = jdbc; }

    public static String sql(String name) {
        try {
            return new ClassPathResource("clients/review/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException missing) {
            throw new UncheckedIOException(missing);
        }
    }

    public Instant now() {
        return jdbc.queryForObject(sql("now"), Map.of(), OffsetDateTime.class).toInstant().truncatedTo(ChronoUnit.MICROS);
    }

    private static Instant time(ResultSet row, String name) throws SQLException {
        var value = row.getObject(name, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static Profile profile(ResultSet row, Set<String> redirects, Set<String> scopes) throws SQLException {
        var category = row.getString("CLIENT_CATEGORY");
        if (category == null) return null;
        Integer consent = row.getObject("REQUIRE_AUTHORIZATION_CONSENT", Integer.class);
        return new Profile(row.getString("CLIENT_NAME"), ClientCategory.valueOf(category),
                row.getString("RESOURCE_AUDIENCE"), row.getString("CLIENT_AUTH_METHOD"),
                consent == null ? null : consent == 1, row.getObject("AUTHORIZATION_CODE_TTL_SECONDS", Integer.class),
                row.getInt("ACCESS_TOKEN_TTL_SECONDS"), row.getString("ACCESS_TOKEN_FORMAT"), redirects, scopes);
    }

    @Override public Snapshot lookup(Boundary boundary, UUID id) {
        return jdbc.query(sql("target"), Map.of("id", id.toString()), rows -> {
            if (!rows.next()) throw new Missing();
            var redirects = new HashSet<String>();
            var scopes = new HashSet<String>();
            var grants = new HashSet<String>();
            var unavailable = new HashSet<String>();
            var client = rows.getString("CLIENT_ID");
            var version = rows.getString("VERSION");
            var status = rows.getString("STATUS");
            var expiry = time(rows, "SECRET_EXPIRES_AT");
            var cutoff = time(rows, "NOT_BEFORE");
            var fields = profile(rows, Set.of(), Set.of());
            do {
                var item = rows.getString("ITEM");
                switch (rows.getString("KIND")) {
                    case null -> throw new Protected();
                    case "G" -> grants.add(item);
                    case "R" -> redirects.add(item);
                    case "S" -> {
                        scopes.add(item);
                        if (rows.getInt("USABLE") == 0) unavailable.add(item);
                    }
                    default -> throw new Protected();
                }
            } while (rows.next());
            var p = new Profile(fields.name(), fields.category(), fields.audience(), fields.method(), fields.consent(),
                    fields.codeSeconds(), fields.tokenSeconds(), fields.format(), redirects, scopes);
            ReviewPolicy.allowed(boundary, client, p, grants);
            return new Snapshot(id, client, version, status, p, unavailable, expiry, cutoff);
        });
    }

    public Map<String, Long> versions(Profile p) {
        if (p == null) return Map.of();
        var versions = new HashMap<String, Long>();
        var params = Map.of("codes", p.scopes(), "mode", p.machine() ? "MACHINE" : "DELEGATED",
                "consent", Boolean.TRUE.equals(p.consent()) ? 1 : 0);
        jdbc.query(sql("scopes"), params, row -> {
            versions.put(row.getString("SCOPE_CODE"), row.getLong("VERSION"));
        });
        if (!versions.keySet().equals(p.scopes())) throw new Conflict();
        return versions;
    }

    public boolean exists(UUID id, String clientId) {
        return jdbc.queryForObject(sql("exists"), Map.of("id", id.toString(), "clientId", clientId), Integer.class) != 0;
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Ticket submit(Boundary boundary, Actor actor, Command command) {
        if (!actor.client().equals(boundary.manager())) throw new Protected();
        var prior = retry(actor, command);
        if (prior.isPresent()) return prior.get();
        var current = command.target() == null ? null : lookup(boundary, command.target());
        var created = now();
        ReviewPolicy.validate(boundary, command, current, created);
        var target = command.target() == null ? UUID.randomUUID() : command.target();
        if (current == null && exists(target, command.clientId())) throw new Conflict();
        var normalized = new Actor(actor.subject(), actor.authenticatedAt().truncatedTo(ChronoUnit.MICROS),
                actor.registration(), actor.client(), actor.revision(), actor.grant(), actor.jti());
        var request = new ReviewRequest(UUID.randomUUID(), created, created.plus(1, ChronoUnit.DAYS),
                normalized, target, command, versions(command.profile()));
        insert(request);
        // Verify Oracle's actual representation before exposing the review digest.
        return read(request.id()).ticket();
    }

    private void insert(ReviewRequest request) {
        var actor = request.actor();
        var command = request.input();
        var p = command.profile();
        String id = request.id().toString();
        var params = new MapSqlParameterSource()
                .addValue("id", id).addValue("command", command.command().toString())
                .addValue("actor", actor.subject().toString()).addValue("caller", actor.registration().toString())
                .addValue("client", actor.client()).addValue("revision", actor.revision())
                .addValue("grant", actor.grant().toString()).addValue("jti", actor.jti().toString())
                .addValue("target", request.registration().toString()).addValue("clientId", command.clientId())
                .addValue("version", command.version()).addValue("action", command.action().name())
                .addValue("reason", command.action().reason)
                .addValue("name", p == null ? null : p.name(), Types.VARCHAR)
                .addValue("category", p == null ? null : p.category().name(), Types.VARCHAR)
                .addValue("method", p == null ? null : p.method(), Types.VARCHAR)
                .addValue("audience", p == null ? null : p.audience(), Types.VARCHAR)
                .addValue("consent", p == null || p.consent() == null ? null : p.consent() ? 1 : 0, Types.INTEGER)
                .addValue("code", p == null ? null : p.codeSeconds(), Types.INTEGER)
                .addValue("ttl", p == null ? null : p.tokenSeconds(), Types.INTEGER)
                .addValue("format", p == null ? null : p.format(), Types.VARCHAR)
                .addValue("digest", HexFormat.of().parseHex(request.digest()), Types.VARBINARY);
        bind(params, "created", request.created());
        bind(params, "expires", request.expires());
        bind(params, "authenticated", actor.authenticatedAt());
        bind(params, "expiry", command.secretExpiresAt());
        jdbc.update(sql("request"), params);
        if (p == null) return;
        String scope = sql("scope"), redirect = sql("redirect");
        request.versions().forEach((code, version) -> jdbc.update(scope, Map.of("id", id, "code", code, "version", version)));
        p.redirects().forEach(uri -> jdbc.update(redirect, Map.of("id", id, "uri", uri)));
    }

    private static void bind(MapSqlParameterSource params, String key, Instant value) {
        params.addValue(key, value == null ? null : value.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE);
    }

    @Override public Optional<Ticket> retry(Actor actor, Command command) {
        var ids = jdbc.queryForList(sql("retry"), Map.of("caller", actor.registration().toString(),
                "actor", actor.subject().toString(), "command", command.command().toString()), String.class);
        if (ids.isEmpty()) return Optional.empty();
        var saved = read(UUID.fromString(ids.getFirst()));
        if (!saved.request().input().equals(command)) throw new Conflict();
        return Optional.of(saved.ticket());
    }

    @Override public Ticket status(Actor actor, UUID request) {
        var saved = read(request);
        var author = saved.request().actor();
        if (!actor.registration().equals(author.registration()) || !actor.subject().equals(author.subject()))
            throw new Missing();
        return saved.ticket();
    }

    public Saved read(UUID id) {
        return jdbc.query(sql("read"), Map.of("id", id.toString()), rows -> {
            if (!rows.next()) throw new Missing();
            var actor = new Actor(uuid(rows, "ACTOR_SUBJECT"), time(rows, "ACTOR_AUTHENTICATED_AT"),
                    uuid(rows, "CALLER_REGISTRATION_ID"), rows.getString("CALLER_CLIENT_ID"),
                    rows.getLong("CALLER_VERSION"), uuid(rows, "GRANT_ID"), uuid(rows, "ACCESS_JTI"));
            var created = time(rows, "CREATED_AT");
            var expires = time(rows, "EXPIRES_AT");
            var target = uuid(rows, "TARGET_REGISTRATION_ID");
            var action = Action.valueOf(rows.getString("ACTION_CODE"));
            var digest = HexFormat.of().formatHex(rows.getBytes("REQUEST_DIGEST"));
            var outcome = rows.getString("OUTCOME");
            if (outcome == null) outcome = time(rows, "CHECKED_AT").isBefore(expires) ? "PENDING" : "EXPIRED";
            var ticket = new Ticket(id, target, digest, expires, outcome, rows.getString("DECISION_REASON"),
                    rows.getString("RESULT_VERSION"), rows.getString("RESULT_STATUS"));
            var command = uuid(rows, "COMMAND_ID");
            var client = rows.getString("TARGET_CLIENT_ID");
            long version = rows.getLong("EXPECTED_VERSION");
            var expiry = time(rows, "SECRET_EXPIRES_AT");
            var fields = profile(rows, Set.of(), Set.of());
            var redirects = new HashSet<String>();
            var scopes = new HashMap<String, Long>();
            do {
                var item = rows.getString("ITEM");
                if (item == null) continue;
                if (rows.getString("REVISION") == null) redirects.add(item);
                else scopes.put(item, rows.getLong("REVISION"));
            } while (rows.next());
            if (fields == null && (!redirects.isEmpty() || !scopes.isEmpty())) throw new Conflict();
            var p = fields == null ? null : new Profile(fields.name(), fields.category(), fields.audience(), fields.method(),
                    fields.consent(), fields.codeSeconds(), fields.tokenSeconds(), fields.format(), redirects, scopes.keySet());
            var input = new Command(command, action == Action.CREATE ? null : target, client, version, action, p, expiry);
            var request = new ReviewRequest(id, created, expires, actor, target, input, scopes);
            if (!request.digest().equals(digest)) throw new Conflict();
            return new Saved(request, ticket);
        });
    }

    private static UUID uuid(ResultSet row, String name) throws SQLException {
        return UUID.fromString(row.getString(name));
    }
}
