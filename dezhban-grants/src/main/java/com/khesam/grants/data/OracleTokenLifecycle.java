package com.khesam.grants.data;

import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.sql.*;
import java.time.OffsetDateTime;
import java.util.*;
import static com.khesam.grants.data.LifecycleSql.read;

@Repository
public class OracleTokenLifecycle implements TokenLifecycle {
    private final NamedParameterJdbcTemplate jdbc;
    private final String select = read("status"), lockCode = read("lock-code"), lockToken = read("lock-jti"),
            revoke = read("client-token");

    public OracleTokenLifecycle(NamedParameterJdbcTemplate jdbc) throws IOException { this.jdbc = jdbc; }

    @Override public Optional<Issued> find(UUID jti) {
        return jdbc.query(select, Map.of("jti", jti.toString()), this::issued);
    }

    private Optional<Issued> issued(ResultSet rs) throws SQLException {
        if (!rs.next()) return Optional.empty();
        var binding = OracleGrantStore.binding(rs);
        boolean familyValid = rs.getInt("FAMILY_VALID") == 1;
        boolean consentValid = rs.getString("ELIGIBLE_ID") != null;
        var grant = UUID.fromString(rs.getString("ID"));
        var client = rs.getString("CLIENT_ID");
        var registration = UUID.fromString(rs.getString("CLIENT_REGISTRATION_ID"));
        long revision = rs.getLong("CLIENT_VERSION");
        var audience = rs.getString("RESOURCE_AUDIENCE");
        var proof = new GrantStore.Proof(UUID.fromString(rs.getString("SUBJECT")), rs.getLong("USER_ID"),
                rs.getLong("AUTHENTICATOR_ID"), rs.getString("METHOD"), UUID.fromString(rs.getString("ATTEMPT_ID")),
                UUID.fromString(rs.getString("CORRELATION_ID")), rs.getObject("AUTHENTICATED_AT", OffsetDateTime.class).toInstant(),
                "REUSED".equals(rs.getString("LOGIN_MODE")));
        var token = new GrantStore.Access(UUID.fromString(rs.getString("JTI")), rs.getString("SIGNING_KEY_ID"),
                rs.getObject("CREATED_AT", OffsetDateTime.class).toInstant(),
                rs.getObject("EXPIRES_AT", OffsetDateTime.class).toInstant());
        Long version = rs.getObject("DEVICE_KEY_VERSION", Long.class);
        var redirect = rs.getString("REDIRECT_URI");
        Set<String> scopes = new HashSet<>();
        do {
            // Duplicate scope rows can indicate a non-unique proof join. Never collapse that ambiguity.
            if (!scopes.add(rs.getString("SCOPE_CODE")) || scopes.size() > 32)
                throw new IllegalStateException("Ambiguous token provenance");
        } while (rs.next());
        return Optional.of(new Issued(grant, registration, client, revision, audience, scopes, proof, version, redirect, token, consentValid, familyValid, binding));
    }

    @Override @Transactional
    public void revoke(Issued issued, UUID caller, long callerRevision) {
        if (!caller.equals(issued.registration()) || issued.deviceVersion() != null)
            throw new IllegalArgumentException("Invalid revocation owner");
        var p = Map.of("id", issued.grant().toString(), "jti", issued.token().jti().toString(),
                "registration", caller.toString(), "revision", callerRevision);
        // Same lock order as the offline operator. Recheck the caller's current revision after any wait.
        if (jdbc.queryForList(lockCode, p, String.class).size() != 1
                || jdbc.queryForList(lockToken, p, String.class).size() != 1)
            throw new IllegalStateException("Missing grant child");
        if (jdbc.update(revoke, p) != 1 && find(issued.token().jti()).isPresent())
            throw new IllegalStateException("Client authorization changed");
    }
}
