package com.khesam.grants.data;

import com.khesam.grants.api.SigningKeyUsage;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.time.*;
import java.util.HashMap;

@Repository
public class OracleSigningKeyUsage implements SigningKeyUsage {
    private final JdbcTemplate jdbc;
    private final String query = LifecycleSql.read("signing-key-usage");

    public OracleSigningKeyUsage(JdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
    }

    @Override public Snapshot read(int marginSeconds) {
        if (marginSeconds < 0) throw new IllegalArgumentException("Invalid time margin");
        return jdbc.query(query, statement -> {
            // A deployment budget must never change the shared template's timeout.
            statement.setQueryTimeout(5);
            statement.setInt(1, marginSeconds);
        }, rows -> {
            if (!rows.next() || !"PRIMARY".equals(rows.getString("DATABASE_ROLE"))
                    || !"DEZHBAN_APP".equals(rows.getString("SESSION_USER_NAME")))
                throw new IllegalStateException("Primary runtime session required");
            var sampled = rows.getObject("DATABASE_TIME", OffsetDateTime.class).toInstant();
            var latest = new HashMap<String, Instant>();
            do {
                var kid = rows.getString("SIGNING_KEY_ID");
                if (kid != null) {
                    var expiry = rows.getObject("LAST_EXPIRY", OffsetDateTime.class).toInstant();
                    if (latest.put(kid, expiry) != null) throw new IllegalStateException("Ambiguous signing key");
                }
            } while (rows.next());
            return new Snapshot(sampled, latest);
        });
    }
}
