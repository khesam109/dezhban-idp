package com.khesam.access.data;

import com.khesam.access.api.MobileAccountReads;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.sql.Types;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;

import static com.khesam.access.data.JdbcAccessPolicy.sql;

@Repository
class JdbcMobileAccountReads implements MobileAccountReads {
    private final NamedParameterJdbcTemplate jdbc;
    private final String lookup;
    private final String insert;

    JdbcMobileAccountReads(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        lookup = sql("effective-access") + sql("mobile-account");
        insert = sql("record-read");
    }

    @Override
    public Decision lookup(Operator actor, UUID target) {
        if (!actor.readScope()) return new Decision(Outcome.DENIED, null, null);
        var parameters = new MapSqlParameterSource()
                .addValue("userId", actor.userId())
                .addValue("subject", actor.subject().toString())
                .addValue("authenticatedAt", actor.authenticatedAt().atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("scope", SCOPE)
                .addValue("target", target.toString());
        return jdbc.query(lookup, parameters, rows -> {
            if (!rows.next()) return new Decision(Outcome.DENIED, null, null);
            if (rows.getString("SUBJECT") == null) return new Decision(Outcome.NOT_FOUND, null, null);
            long version = rows.getLong("VERSION");
            boolean enabled = rows.getInt("ENABLED") == 1;
            var roles = new ArrayList<Role>();
            do {
                String code = rows.getString("ROLE_CODE");
                if (code != null) roles.add(new Role(code, rows.getString("STATUS"), rows.getString("ASSIGNMENT_ID")));
            } while (rows.next());
            return new Decision(Outcome.ALLOWED, new Account(target, enabled, roles), version);
        });
    }

    @Override
    public void record(UUID id, Operator actor, UUID target, Outcome outcome) {
        int count = jdbc.update(insert, Map.of("id", id.toString(), "subject", actor.subject().toString(),
                "registration", actor.registration().toString(), "client", actor.client(), "version", actor.version(),
                "grant", actor.grant().toString(), "jti", actor.jti().toString(),
                "target", target.toString(), "outcome", outcome.name()));
        if (count != 1) throw new IllegalStateException("Missing support audit");
    }
}
