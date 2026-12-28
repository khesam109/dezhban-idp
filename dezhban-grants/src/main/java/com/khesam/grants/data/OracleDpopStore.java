package com.khesam.grants.data;

import com.khesam.grants.api.*;
import com.khesam.grants.api.RefreshStore.*;
import com.khesam.grants.data.OracleRefreshStore.Window;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.*;

import java.io.IOException;
import java.sql.*;
import java.time.*;
import java.util.*;
import java.util.function.BooleanSupplier;

import static com.khesam.grants.data.OracleGrantStore.*;
import static org.springframework.transaction.annotation.Propagation.*;

@Repository
public class OracleDpopStore implements DpopStore {
    private final NamedParameterJdbcTemplate jdbc;
    private final OracleRefreshStore rotation;
    private final String claim = sql("dpop/claim"), fresh = sql("dpop/fresh"), mobile = sql("dpop/mobile"),
            account = sql("dpop/owner"), client = sql("native/client"), family = sql("refresh/lock"),
            live = sql("refresh/live"), window = sql("dpop/window"), spend = sql("refresh/spend");

    public OracleDpopStore(NamedParameterJdbcTemplate jdbc, OracleRefreshStore rotation) throws IOException {
        this.jdbc = jdbc;
        this.rotation = rotation;
    }

    // A failed exchange must never release the signed request for a second attempt.
    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 4)
    public boolean claim(String jkt, String proofDigest, Instant issued) {
        try {
            var decoder = Base64.getUrlDecoder();
            return jdbc.update(claim, Map.of("jkt", decoder.decode(jkt), "proof", decoder.decode(proofDigest),
                    "iat", utc(issued))) == 1;
        } catch (DuplicateKeyException duplicate) {
            return false;
        }
    }

    private static MapSqlParameterSource parameters(Owner caller, String secret) {
        return new MapSqlParameterSource("registration", caller.registration().toString())
                .addValue("revision", caller.revision()).addValue("digest", digest(secret));
    }

    @Override public Optional<Presentation> mobile(Owner owner, String secret) {
        return jdbc.query(mobile, parameters(owner, secret), rs -> {
            if (!rs.next()) return Optional.empty();
            var id = UUID.fromString(rs.getString("ID"));
            var proof = new GrantStore.Proof(UUID.fromString(rs.getString("SUBJECT")), rs.getLong("USER_ID"),
                    rs.getLong("AUTHENTICATOR_ID"), "DEVICE_BOUND", UUID.fromString(rs.getString("ATTEMPT_ID")),
                    UUID.fromString(rs.getString("CORRELATION_ID")), time(rs,"AUTHENTICATED_AT"), false);
            var binding = binding(rs);
            var deadline = time(rs,"ABSOLUTE_EXPIRES_AT");
            var audience = rs.getString("RESOURCE_AUDIENCE");
            long version = rs.getLong("DEVICE_KEY_VERSION");
            int generation = rs.getInt("GENERATION");
            boolean spent = rs.getObject("CONSUMED_AT") != null;
            Set<String> scopes = new HashSet<>();
            do {
                if (!scopes.add(rs.getString("SCOPE_CODE")) || scopes.size() > 32)
                    throw new IllegalStateException("Ambiguous native grant");
            } while (rs.next());
            return Optional.of(new Presentation(new Mobile(id, owner, audience, proof, version, binding, scopes, deadline),
                    generation, spent));
        });
    }

    private static Instant time(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }

    private Optional<Window> allowed(MapSqlParameterSource p, GrantStore.Binding binding) {
        p.addValue("jkt", Base64.getUrlDecoder().decode(binding.jkt()));
        return jdbc.query(window, p, (rs, i) -> new Window(time(rs,"CHECKED_AT"), time(rs,"DEADLINE"),
                rs.getInt("REFRESH_IDLE_SECONDS"))).stream().findFirst();
    }

    @Transactional(propagation = MANDATORY)
    void open(MapSqlParameterSource p, GrantStore.Binding binding, NativeFlowStore.Issuance grant) {
        if (!one(fresh, p.addValue("iat", utc(grant.proofTime())))) throw new IllegalStateException("Stale proof");
        rotation.issue(p, allowed(p, binding).orElseThrow(), grant.next(), 0);
    }

    private boolean one(String statement, MapSqlParameterSource p) {
        return jdbc.queryForList(statement, p).size() == 1;
    }

    private Optional<Presentation> lock(MapSqlParameterSource p, Mobile original, String secret, Instant proofTime) {
        p.addValue("owner", original.proof().user()).addValue("id", original.grant().toString())
                .addValue("iat", utc(proofTime));
        // Native grants have no code row. Lock in device-issuance order before serializing on the family.
        if (!one(account,p) || !one(client,p) || !one(family,p) || !one(fresh,p)) return Optional.empty();
        return mobile(original.owner(), secret).filter(row -> row.grant().equals(original));
    }

    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 8)
    public Optional<Issued> renew(Presentation original, String secret, Instant proofTime, GrantStore.Access token,
                                  Successor next, BooleanSupplier current) {
        var grant = original.grant();
        var p = parameters(grant.owner(), secret);
        var row = lock(p, grant, secret, proofTime);
        if (row.isEmpty() || !current.getAsBoolean() || !one(fresh,p)) return Optional.empty();
        var head = jdbc.queryForList(live,p);
        if (head.size() != 1) return Optional.empty();
        int generation = row.get().generation();
        int active = ((Number)head.getFirst().get("CURRENT_GENERATION")).intValue();
        if (row.get().spent() && generation < active) {
            // Only a distinct verified presentation reaches this point. Commit before the HTTP error.
            rotation.terminate(p, "REFRESH_REUSE", generation);
            return Optional.empty();
        }
        if (generation != active || row.get().spent() || token == null || generation == Integer.MAX_VALUE)
            return Optional.empty();
        p.addValue("generation", generation).addValue("version", head.getFirst().get("VERSION"))
                .addValue("issued", utc(token.issued())).addValue("expires", utc(token.expires()))
                .addValue("kid", token.keyId()).addValue("jti", token.jti().toString());
        var allowed = allowed(p, grant.binding()).filter(w -> w.deadline().equals(grant.deadline()));
        if (allowed.isEmpty() || jdbc.update(spend, p.addValue("now", utc(allowed.get().now()))) != 1)
            return Optional.empty();
        return Optional.of(rotation.issue(p, allowed.get(), next, generation + 1));
    }

    @Override @Transactional(propagation = REQUIRES_NEW, timeout = 8)
    public void withdraw(Presentation original, String secret, Instant proofTime) {
        var p = parameters(original.grant().owner(), secret);
        if (lock(p, original.grant(), secret, proofTime).isPresent()) rotation.terminate(p, "CLIENT_REQUEST", null);
    }
}
