package com.khesam.grants.data;

import com.khesam.grants.api.GrantStore;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.time.temporal.ChronoUnit.MICROS;

@Repository
public class OracleGrantStore implements GrantStore {
    private final NamedParameterJdbcTemplate jdbc;
    private final String possession = sql("dpop/code");
    private final String issue, scope, code, find, lock, consume, token, replay, lockConsent, eligible, familyReplay;

    public OracleGrantStore(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        issue = sql("issue");
        scope = sql("scope");
        code = sql("code");
        find = sql("find");
        lock = sql("lock");
        consume = sql("consume");
        token = sql("token");
        replay = sql("replay");
        familyReplay = sql("refresh/code-reuse");
        lockConsent = sql("consent/lock-grant");
        eligible = sql("consent/eligible");
    }

    static String sql(String name) throws IOException {
        return new ClassPathResource("grants/" + name + ".sql").getContentAsString(UTF_8);
    }

    static byte[] digest(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static OffsetDateTime utc(Instant time) {
        return time.truncatedTo(MICROS).atOffset(ZoneOffset.UTC);
    }

    static MapSqlParameterSource key(UUID id, String value) {
        return new MapSqlParameterSource("id", id.toString()).addValue("digest", digest(value));
    }

    @Override @Transactional
    public void issue(Grant grant, String value) {
        issue(grant, value, null);
    }

    // Only the consent writer may supply an approval, inside the same transaction.
    @Transactional(propagation = Propagation.MANDATORY)
    void issue(Grant grant, String value, UUID approval) {
        issue(grant, value, approval, null);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    void issue(Grant grant, String value, UUID approval, Binding binding) {
        var proof = grant.proof();
        var params = key(grant.id(), value)
                .addValue("decision", approval == null ? null : approval.toString(), java.sql.Types.VARCHAR)
                .addValue("issued", utc(grant.issued())).addValue("expires", utc(grant.expires()))
                .addValue("registration", grant.registration().toString()).addValue("revision", grant.revision())
                .addValue("subject", proof.subject().toString()).addValue("attempt", proof.attempt().toString())
                .addValue("authenticated", utc(proof.authenticatedAt())).addValue("mode", proof.reused() ? "REUSED" : "INTERACTIVE")
                .addValue("audience", grant.audience()).addValue("redirect", grant.redirect())
                .addValue("challenge", Base64.getUrlDecoder().decode(grant.challenge()));
        params.addValue("jkt", binding == null ? null : Base64.getUrlDecoder().decode(binding.jkt()), java.sql.Types.BINARY)
                .addValue("attestation", binding == null ? null : Base64.getUrlDecoder().decode(binding.evidence()), java.sql.Types.BINARY)
                .addValue("profile", binding == null ? null : binding.profile(), java.sql.Types.VARCHAR)
                .addValue("policy", binding == null ? null : binding.policy(), java.sql.Types.VARCHAR);
        jdbc.update(issue, params);
        jdbc.batchUpdate(scope, grant.scopes().stream().map(s -> new MapSqlParameterSource("id", grant.id().toString())
                .addValue("scope", s)).toArray(MapSqlParameterSource[]::new));
        jdbc.update(code, params);
        // A session FK can also identify a failed save. Require the exact successful factor
        // through the restricted evidence view before releasing the redirect.
        var saved = find(value).orElseThrow(() -> new IllegalStateException("Missing grant evidence")).grant();
        if (jdbc.queryForList(eligible, params, String.class).size() != 1
                || !saved.id().equals(grant.id()) || !saved.client().equals(grant.client())
                || !saved.scopes().equals(grant.scopes()) || saved.proof().user() != proof.user()
                || saved.proof().authenticator() != proof.authenticator() || !saved.proof().method().equals(proof.method())
                || !saved.proof().correlation().equals(proof.correlation())) throw new IllegalStateException("Invalid grant evidence");
    }

    @Override public Optional<Stored> find(String value) {
        return jdbc.query(find, Map.of("digest", digest(value)), OracleGrantStore::read);
    }

    static Binding binding(ResultSet rs) throws SQLException {
        var key = rs.getBytes("DPOP_JKT");
        if (key == null) return null;
        var encoder = Base64.getUrlEncoder().withoutPadding();
        return new Binding(encoder.encodeToString(key), encoder.encodeToString(rs.getBytes("DPOP_EVIDENCE_DIGEST")),
                rs.getString("DPOP_PROFILE_ID"), rs.getString("DPOP_POLICY_VERSION"));
    }

    static Optional<Stored> read(ResultSet rs) throws SQLException {
        if (!rs.next()) return Optional.empty();
        var binding = binding(rs);
        var proof = new Proof(UUID.fromString(rs.getString("SUBJECT")), rs.getLong("USER_ID"),
                rs.getLong("AUTHENTICATOR_ID"), rs.getString("METHOD"), UUID.fromString(rs.getString("LOGIN_ATTEMPT_ID")),
                UUID.fromString(rs.getString("CORRELATION_ID")), rs.getObject("AUTHENTICATED_AT", OffsetDateTime.class).toInstant(),
                rs.getString("LOGIN_MODE").equals("REUSED"));
        var id = UUID.fromString(rs.getString("ID"));
        var client = rs.getString("CLIENT_ID");
        var registration = UUID.fromString(rs.getString("CLIENT_REGISTRATION_ID"));
        var revision = rs.getLong("CLIENT_VERSION");
        var audience = rs.getString("RESOURCE_AUDIENCE");
        var redirect = rs.getString("REDIRECT_URI");
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(rs.getBytes("PKCE_CHALLENGE"));
        var issued = rs.getObject("CREATED_AT", OffsetDateTime.class).toInstant();
        var expires = rs.getObject("EXPIRES_AT", OffsetDateTime.class).toInstant();
        boolean spent = rs.getObject("CONSUMED_AT") != null;
        Set<String> scopes = new HashSet<>();
        do {
            if (!scopes.add(rs.getString("SCOPE_CODE"))) throw new IllegalStateException("Ambiguous grant evidence");
        } while (rs.next());
        return Optional.of(new Stored(new Grant(id, registration, client, revision, audience, proof, scopes,
                redirect, challenge, issued, expires), spent, binding));
    }

    @Override @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean redeem(UUID id, String value, Access candidate) {
        return redeem(id, value, candidate, null);
    }

    private boolean matches(MapSqlParameterSource p, Possession proof) {
        p.addValue("jkt", proof == null ? null : Base64.getUrlDecoder().decode(proof.jkt()), java.sql.Types.BINARY)
                .addValue("iat", utc(proof == null ? Instant.EPOCH : proof.issued()));
        return jdbc.queryForList(possession, p, String.class).size() == 1;
    }

    @Override @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean redeem(UUID id, String value, Access candidate, Possession proof) {
        var params = key(id, value).addValue("renewable", 0).addValue("issued", utc(candidate.issued())).addValue("expires", utc(candidate.expires()))
                .addValue("jti", candidate.jti().toString()).addValue("kid", candidate.keyId());
        // Oracle may wait here. A separate UPDATE samples database time *after* the wait.
        if (jdbc.queryForList(lock, params, String.class).size() != 1) return false;
        // Lock code before pair. Withdrawal only locks the pair. The next statement
        // samples the withdrawal boundary again after any wait under READ COMMITTED.
        jdbc.queryForList(lockConsent, params, String.class);
        if (!matches(params, proof)) return false;
        if (jdbc.update(consume, params) != 1) {
            // A racing valid redemption can have committed since PKCE verification.
            // Returning normally commits the revocation before the adapter raises invalid_grant.
            terminateReplay(params);
            return false;
        }
        if (jdbc.update(token, params) != 1) throw new IllegalStateException("Missing token metadata");
        return true;
    }

    @Override @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void replay(UUID id, String value) { replay(id, value, null); }

    @Override @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void replay(UUID id, String value, Possession proof) {
        var params = key(id, value);
        if (jdbc.queryForList(lock, params, String.class).size() == 1 && matches(params, proof)) terminateReplay(params);
    }

    private void terminateReplay(MapSqlParameterSource params) {
        // The code lock serializes this with first issue. A family can still renew
        // after its original JWT expires, so closing A0 alone would be insufficient.
        jdbc.update(familyReplay, params);
        jdbc.update(replay, params);
    }
}
