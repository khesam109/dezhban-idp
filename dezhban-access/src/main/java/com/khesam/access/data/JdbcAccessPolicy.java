package com.khesam.access.data;

import com.khesam.access.api.AccessPolicy;
import com.khesam.access.api.EffectiveAccess;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Types;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.UUID;

/** A read projection. Loading mutable entities or lazy collections would split the decision across queries. */
@Repository
class JdbcAccessPolicy implements AccessPolicy {
    private final NamedParameterJdbcTemplate jdbc;
    private final String query;

    JdbcAccessPolicy(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        this.query = sql("effective-access") + sql("list-access");
    }

    static String sql(String name) throws IOException {
        return new ClassPathResource("access/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
    }

    @Override
    public EffectiveAccess evaluate(long userId, UUID subject, Instant authenticatedAt) {
        var parameters = new MapSqlParameterSource()
                .addValue("userId", userId)
                .addValue("subject", subject.toString())
                .addValue("authenticatedAt", authenticatedAt.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE);
        // No cache or stale fallback. On failure propagate the exception instead of authorizing partial results.
        return jdbc.query(query, parameters, rows -> {
            var permissions = new HashSet<String>();
            var scopes = new HashSet<String>();
            while (rows.next()) {
                switch (rows.getString("KIND")) {
                    case "P" -> permissions.add(rows.getString("CODE"));
                    case "S" -> scopes.add(rows.getString("CODE"));
                    default -> throw new IllegalStateException("Unknown access projection");
                }
            }
            return new EffectiveAccess(permissions, scopes);
        });
    }
}
