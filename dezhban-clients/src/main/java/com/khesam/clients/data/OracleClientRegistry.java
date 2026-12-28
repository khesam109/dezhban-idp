package com.khesam.clients.data;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.clients.domain.Registration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.*;

@Repository
public class OracleClientRegistry implements ClientRegistry {
    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;
    private final String registration;
    private final String identity;

    public OracleClientRegistry(NamedParameterJdbcTemplate jdbc, Clock clock) throws IOException {
        this.jdbc = jdbc;
        this.clock = clock;
        registration = new ClassPathResource("clients/registration.sql").getContentAsString(StandardCharsets.UTF_8);
        identity = new ClassPathResource("clients/identity.sql").getContentAsString(StandardCharsets.UTF_8);
    }

    @Override public Optional<ClientPolicy> active(String clientId) {
        return byClientId(clientId).map(Registration::policy);
    }

    @Override public Optional<Identity> identify(UUID registrationId) {
        return jdbc.query(identity, Map.of("id", registrationId.toString()), (rs, row) ->
                new Identity(UUID.fromString(rs.getString("ID")), rs.getString("CLIENT_ID"),
                        ClientCategory.valueOf(rs.getString("CLIENT_CATEGORY")), rs.getString("STATUS"),
                        rs.getLong("VERSION"))).stream().findFirst();
    }

    // Only the internal SAS adapter needs a verifier. Keep these out of the public feature API.
    public Optional<Registration> byClientId(String clientId) {
        if (clientId == null || clientId.isBlank() || clientId.length() > 100) return Optional.empty();
        return load(null, clientId);
    }

    public Optional<Registration> byId(String id) {
        if (id == null || id.length() != 36) return Optional.empty();
        return load(id, null);
    }

    private Optional<Registration> load(String id, String clientId) {
        // Exactly one lookup key. Never interpret a public identifier as a registration UUID.
        var params = new MapSqlParameterSource().addValue("id", id, Types.VARCHAR)
                .addValue("clientId", clientId, Types.VARCHAR);
        return jdbc.query(registration, params, this::read).filter(row -> row.usableAt(clock.instant()));
    }

    private Optional<Registration> read(ResultSet rs) throws SQLException {
        if (!rs.next()) return Optional.empty();
        ClientPolicy.RefreshPolicy refresh = null;
        var grants = new HashSet<String>();
        var callbacks = new HashSet<String>();
        var scopes = new HashMap<String, ClientPolicy.Scope>();
        var id = UUID.fromString(rs.getString("ID"));
        var clientId = rs.getString("CLIENT_ID");
        var name = rs.getString("CLIENT_NAME");
        var created = instant(rs, "CREATED_AT");
        var cutoff = instant(rs, "NOT_BEFORE");
        long version = rs.getLong("VERSION");
        var status = rs.getString("STATUS");
        var category = ClientCategory.valueOf(rs.getString("CLIENT_CATEGORY"));
        var mode = rs.getString("ACCESS_MODE");
        var audience = rs.getString("RESOURCE_AUDIENCE");
        var method = rs.getString("CLIENT_AUTH_METHOD");
        var verifier = rs.getString("SECRET_HASH");
        var expiry = instant(rs, "SECRET_EXPIRES_AT");
        Integer consent = rs.getObject("REQUIRE_AUTHORIZATION_CONSENT", Integer.class);
        Integer codeSeconds = rs.getObject("AUTHORIZATION_CODE_TTL_SECONDS", Integer.class);
        int ttl = rs.getInt("ACCESS_TOKEN_TTL_SECONDS");
        var format = rs.getString("ACCESS_TOKEN_FORMAT");
        do {
            switch (rs.getString("KIND")) {
                case "G" -> {
                    var item = rs.getString("ITEM");
                    grants.add(item);
                    if ("refresh_token".equals(item)) {
                        refresh = new ClientPolicy.RefreshPolicy(rs.getInt("REFRESH_IDLE_SECONDS"),
                                rs.getInt("REFRESH_ABSOLUTE_SECONDS"));
                    }
                }
                case "R" -> callbacks.add(rs.getString("ITEM"));
                case "S" -> scopes.put(rs.getString("ITEM"),
                        new ClientPolicy.Scope(rs.getLong("SCOPE_VERSION"), rs.getString("DESCRIPTION")));
                default -> throw new IllegalStateException("Unknown registration item");
            }
        } while (rs.next());
        return Optional.of(new Registration(id, clientId, name, created, cutoff, version, status, category, mode,
                audience, method, verifier, expiry, consent == null ? null : consent == 1, codeSeconds, ttl,
                format, grants, callbacks, scopes.keySet(), scopes, refresh));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        var time = rs.getObject(column, OffsetDateTime.class);
        return time == null ? null : time.toInstant();
    }
}
