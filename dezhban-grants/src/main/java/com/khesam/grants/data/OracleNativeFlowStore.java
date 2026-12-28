package com.khesam.grants.data;

import com.khesam.grants.api.*;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.*;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.*;

import java.io.IOException;
import java.sql.*;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

@Repository
public class OracleNativeFlowStore implements NativeFlowStore {
    private final NamedParameterJdbcTemplate jdbc;
    private final OracleGrantStore grants;
    private final OracleDpopStore dpop;
    private final Map<String, String> statements = new HashMap<>();

    public OracleNativeFlowStore(NamedParameterJdbcTemplate jdbc, OracleGrantStore grants, OracleDpopStore dpop) throws IOException {
        this.dpop = dpop;
        this.jdbc = jdbc;
        this.grants = grants;
        for (String name : List.of("create","read","lock","client","verify","link","password","reserve","attach",
                "issue","evidence","scope","token","lock-enrollment","current-enrollment")) {
            String prefix = name.equals("scope") || name.equals("token") ? "grants/" : "grants/native/";
            statements.put(name, new ClassPathResource(prefix + name + ".sql").getContentAsString(UTF_8));
        }
    }

    private static UUID uuid(ResultSet rs, String column) throws SQLException {
        var value = rs.getString(column);
        return value == null ? null : UUID.fromString(value);
    }

    private static String encoded(ResultSet rs, String column) throws SQLException {
        var bytes = rs.getBytes(column);
        return bytes == null ? null : Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static Instant time(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }

    private static byte[] bytes(String value) { return Base64.getUrlDecoder().decode(value); }

    private static MapSqlParameterSource params(Flow f) {
        return new MapSqlParameterSource("flow", f.id().toString()).addValue("digest", bytes(f.digest()))
                .addValue("registration", f.registration().toString()).addValue("revision", f.revision());
    }

    private void write(String statement, MapSqlParameterSource p) {
        if (jdbc.update(statements.get(statement), p) != 1) throw new IllegalStateException("Native transition rejected");
    }

    private void requireOne(String statement, MapSqlParameterSource p) {
        if (jdbc.queryForList(statements.get(statement), p, String.class).size() != 1)
            throw new IllegalStateException("Missing native evidence");
    }

    @Override public void create(Flow f) {
        write("create", params(f).addValue("created", f.created().atOffset(ZoneOffset.UTC))
                .addValue("expires", f.expires().atOffset(ZoneOffset.UTC)).addValue("purpose", f.purpose().name())
                .addValue("nonce", bytes(f.nonce())).addValue("profile", f.profile()).addValue("policy", f.policy()));
    }

    @Override public Optional<Flow> find(UUID id) {
        return jdbc.query(statements.get("read"), Map.of("flow", id.toString()), (rs, i) ->
                new Flow(id, time(rs,"CREATED_AT"), time(rs,"EXPIRES_AT"), Purpose.valueOf(rs.getString("PURPOSE")),
                        uuid(rs,"CLIENT_REGISTRATION_ID"), rs.getLong("CLIENT_VERSION"), encoded(rs,"NONCE"),
                        encoded(rs,"REQUEST_DIGEST"), rs.getString("PROFILE_ID"), rs.getString("POLICY_VERSION"),
                        uuid(rs,"INSTALLATION_TAG"), encoded(rs,"INSTALLATION_SPKI"), uuid(rs,"BROWSER_GRANT_ID"),
                        rs.getObject("RESERVED_AT") != null, uuid(rs,"CHALLENGE_ID"),
                        rs.getBytes("DPOP_JKT") == null ? null : new GrantStore.Binding(encoded(rs,"DPOP_JKT"),
                                encoded(rs,"DPOP_EVIDENCE_DIGEST"), rs.getString("PROFILE_ID"), rs.getString("POLICY_VERSION")))).stream().findFirst();
    }

    // Sample database time in a separate statement after any wait for a competing transaction.
    private void transition(String name, MapSqlParameterSource p) {
        requireOne("lock", p);
        write(name, p);
    }

    @Override @Transactional
    public boolean verify(Flow f, UUID tag, String spki, String evidence, GrantStore.Binding binding, byte[] proofFingerprint) {
        var p = params(f).addValue("tag", tag.toString()).addValue("spki", bytes(spki))
                .addValue("fingerprint", proofFingerprint, Types.BINARY)
                .addValue("evidence", bytes(evidence))
                .addValue("jkt", binding == null ? null : bytes(binding.jkt()), Types.BINARY)
                .addValue("attestation", binding == null ? null : bytes(binding.evidence()), Types.BINARY);
        requireOne("lock", p);
        // An ineligible key is a normal rejection. Let only storage failures cross the repository boundary.
        return jdbc.update(statements.get("verify"), p) == 1;
    }

    @Override @Transactional public void link(Flow f, GrantStore.Grant grant, String code) {
        // The losing browser tab must roll back its code too.
        grants.issue(grant, code, null, f.dpop());
        transition("link", params(f).addValue("id", grant.id().toString()));
    }

    @Override public Optional<GrantStore.Proof> password(Flow f, String codeDigest) {
        return jdbc.query(statements.get("password"), params(f).addValue("code", bytes(codeDigest)), (rs, i) ->
                new GrantStore.Proof(uuid(rs,"SUBJECT"), rs.getLong("USER_ID"), rs.getLong("AUTHENTICATOR_ID"),
                        "PASSWORD", uuid(rs,"LOGIN_ATTEMPT_ID"), uuid(rs,"CORRELATION_ID"),
                        time(rs,"AUTHENTICATED_AT"), false)).stream().findFirst();
    }

    @Override @Transactional public void reserve(Flow f) { transition("reserve", params(f)); }

    @Override @Transactional public void attach(Flow f, UUID challenge) {
        transition("attach", params(f).addValue("challenge", challenge.toString()));
    }

    @Override @Transactional(propagation = Propagation.MANDATORY)
    public void lockEnrollment(Flow f, UUID attempt) {
        var p = params(f).addValue("attempt", attempt.toString());
        requireOne("lock-enrollment", p);
        requireOne("current-enrollment", p);
    }

    @Override @Transactional(propagation = Propagation.MANDATORY)
    public void lockClient(Flow f) { requireOne("client", params(f)); }

    @Override @Transactional(propagation = Propagation.MANDATORY)
    public void issue(Flow f, Issuance grant) {
        var proof = grant.proof();
        var token = grant.access();
        var p = params(f).addValue("id", grant.grant().toString()).addValue("owner", proof.user())
                .addValue("authenticator", proof.authenticator()).addValue("keyVersion", grant.keyVersion())
                .addValue("subject", proof.subject().toString()).addValue("attempt", proof.attempt().toString())
                .addValue("authenticated", proof.authenticatedAt().atOffset(ZoneOffset.UTC))
                .addValue("binding", bytes(grant.binding())).addValue("audience", grant.audience())
                .addValue("jti", token.jti().toString()).addValue("kid", token.keyId())
                .addValue("issued", token.issued().atOffset(ZoneOffset.UTC))
                .addValue("expires", token.expires().atOffset(ZoneOffset.UTC));
        transition("issue", p);
        requireOne("evidence", p);
        for (var scope : grant.scopes()) write("scope", p.addValue("scope", scope));
        if (f.dpop() == null) write("token", p);
        else dpop.open(p, f.dpop(), grant);
    }
}
