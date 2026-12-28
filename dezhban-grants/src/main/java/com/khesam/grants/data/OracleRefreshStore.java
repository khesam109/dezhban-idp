package com.khesam.grants.data;

import com.khesam.grants.api.GrantStore.Access;
import com.khesam.grants.api.GrantStore.Grant;
import com.khesam.grants.api.GrantStore.Stored;
import com.khesam.grants.api.RefreshStore;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.*;

import java.io.IOException;
import java.sql.Types;
import java.time.*;
import java.util.*;

import static com.khesam.grants.data.OracleGrantStore.*;
import static org.springframework.transaction.annotation.Propagation.REQUIRES_NEW;

@Repository
public class OracleRefreshStore implements RefreshStore {
    private final NamedParameterJdbcTemplate jdbc;
    private final String sqlFind = sql("find"), resolve = sql("refresh/resolve"), grant = sql("refresh/grant"),
            lockCode = sql("lifecycle/lock-code"), lockPair = sql("consent/lock-grant"),
            lockFamily = sql("refresh/lock"), lockDigest = sql("lock"), live = sql("refresh/live"),
            policy = sql("refresh/policy"), create = sql("refresh/create"), consume = sql("consume"),
            insert = sql("refresh/insert"), access = sql("refresh/access"), spend = sql("refresh/spend"),
            advance = sql("refresh/advance"), close = sql("refresh/close"), replay = sql("refresh/code-reuse");

    public OracleRefreshStore(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
    }

    private record Token(UUID id, int generation, boolean spent, Instant issued, Instant expires, Instant deadline) {}
    private record Current(long version, int generation) {}
    private record Window(Instant now, Instant deadline, int idleSeconds) {}

    private static MapSqlParameterSource owner(Owner owner) {
        return new MapSqlParameterSource("registration", owner.registration().toString())
                .addValue("revision", owner.revision());
    }

    private Optional<Token> token(MapSqlParameterSource p) {
        return jdbc.query(resolve, p, (rs, i) -> new Token(UUID.fromString(rs.getString("GRANT_ID")),
                rs.getInt("GENERATION"), rs.getObject("CONSUMED_AT") != null,
                rs.getObject("CREATED_AT", OffsetDateTime.class).toInstant(),
                rs.getObject("EXPIRES_AT", OffsetDateTime.class).toInstant(),
                rs.getObject("ABSOLUTE_EXPIRES_AT", OffsetDateTime.class).toInstant())).stream().findFirst();
    }

    private Optional<Grant> original(MapSqlParameterSource p) {
        return jdbc.query(grant, p, OracleGrantStore::read).map(Stored::grant);
    }

    @Override public Optional<Presentation> find(Owner caller, String secret) {
        var p = owner(caller).addValue("digest", digest(secret));
        return token(p).flatMap(row -> original(p.addValue("id", row.id().toString()))
                .map(g -> new Presentation(g, row.issued(), row.expires(), row.deadline(), row.spent())));
    }

    private Optional<Window> window(MapSqlParameterSource p, Grant source, Access candidate, Successor next, LocalCheck check) {
        if (candidate == null || next == null || !candidate.expires().isAfter(candidate.issued())
                || candidate.issued().getNano() != 0 || candidate.expires().getNano() != 0
                || !check.permits(source)) return Optional.empty();
        p.addValue("trustedUntil", utc(next.trustedUntil()))
                .addValue("issued", utc(candidate.issued())).addValue("expires", utc(candidate.expires()))
                .addValue("jti", candidate.jti().toString()).addValue("kid", candidate.keyId());
        // Use the database clock after waiting and revalidating. A prior browser session
        // or a rotation can never move the absolute deadline anchored to authentication.
        return jdbc.query(policy, p, (rs, i) -> new Window(
                rs.getObject("CHECKED_AT", OffsetDateTime.class).toInstant(),
                rs.getObject("DEADLINE", OffsetDateTime.class).toInstant(),
                rs.getInt("REFRESH_IDLE_SECONDS"))).stream().findFirst();
    }

    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 8)
    public Optional<Issued> open(Owner caller, Grant source, String code, Access candidate, Successor next, LocalCheck check) {
        if (!source.registration().equals(caller.registration()) || source.revision() != caller.revision())
            return Optional.empty();
        var p = owner(caller).addValue("id", source.id().toString()).addValue("digest", digest(code))
                .addValue("renewable", 1);
        if (jdbc.queryForList(lockDigest, p, String.class).size() != 1) return Optional.empty();
        jdbc.queryForList(lockPair, p, String.class);
        // Verify the exact persisted evidence before a replay can mutate a family.
        var saved = jdbc.query(sqlFind, p, OracleGrantStore::read);
        if (saved.isEmpty() || !source.equals(saved.get().grant())) return Optional.empty();
        if (saved.get().consumed()) {
            jdbc.update(replay, p);
            return Optional.empty();
        }
        var allowed = window(p, source, candidate, next, check);
        if (allowed.isEmpty() || jdbc.update(consume, p) != 1) return Optional.empty();
        return Optional.of(issue(p, allowed.get(), next, 0));
    }

    private Optional<Token> locked(MapSqlParameterSource p) {
        var before = token(p);
        if (before.isEmpty()) return Optional.empty();
        p.addValue("id", before.get().id().toString());
        if (jdbc.queryForList(lockCode, p, String.class).size() != 1) return Optional.empty();
        jdbc.queryForList(lockPair, p, String.class);
        if (jdbc.queryForList(lockFamily, p, String.class).size() != 1) return Optional.empty();
        // The digest may have become spent while waiting under READ COMMITTED.
        return token(p).filter(t -> t.id().equals(before.get().id()));
    }

    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 8)
    public Optional<Issued> rotate(Owner caller, String secret, Access candidate, Successor next, LocalCheck check) {
        var p = owner(caller).addValue("digest", digest(secret));
        var presented = locked(p);
        if (presented.isEmpty()) return Optional.empty();
        var row = presented.get();
        var current = jdbc.query(live, p, (rs, i) ->
                new Current(rs.getLong("VERSION"), rs.getInt("CURRENT_GENERATION"))).stream().findFirst();
        if (current.isEmpty()) return Optional.empty();
        var head = current.get();
        int generation = row.generation();
        if (row.spent() && generation < head.generation()) {
            // Commit the security decision independently of the caller's OAuth error.
            // Neither a missing candidate nor expiry of this predecessor hides reuse.
            terminate(p, "REFRESH_REUSE", generation);
            return Optional.empty();
        }
        if (row.spent() || generation != head.generation() || generation == Integer.MAX_VALUE)
            return Optional.empty();
        var allowed = original(p).flatMap(g -> window(p, g, candidate, next, check));
        if (allowed.isEmpty() || !allowed.get().deadline().equals(row.deadline())) return Optional.empty();
        p.addValue("version", head.version()).addValue("generation", generation)
                .addValue("now", utc(allowed.get().now()));
        if (jdbc.update(spend, p) != 1) return Optional.empty();
        // No normal failure returns after spending. Roll back all four writes together.
        return Optional.of(issue(p, allowed.get(), next, generation + 1));
    }

    private Issued issue(MapSqlParameterSource p, Window window, Successor next, int generation) {
        var expires = window.now().plusSeconds(window.idleSeconds());
        if (expires.isAfter(window.deadline())) expires = window.deadline();
        String secret = next.secret();
        p.addValue("now", utc(window.now())).addValue("idle", window.idleSeconds())
                .addValue("deadline", utc(window.deadline())).addValue("next", generation)
                .addValue("nextDigest", digest(secret)).addValue("refreshExpires", utc(expires));
        if (generation == 0) write(create, p);
        write(insert, p);
        write(access, p);
        if (generation != 0) write(advance, p);
        return new Issued(secret, expires, generation);
    }

    private void write(String statement, MapSqlParameterSource p) {
        if (jdbc.update(statement, p) != 1) throw new IllegalStateException("Refresh transition rejected");
    }

    private void terminate(MapSqlParameterSource p, String reason, Integer generation) {
        write(close, p.addValue("reason", reason).addValue("replayed", generation, Types.INTEGER));
    }

    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 8)
    public void revoke(Owner caller, String secret) {
        var p = owner(caller).addValue("digest", digest(secret));
        if (locked(p).isPresent()) terminate(p, "CLIENT_REQUEST", null);
    }
}
