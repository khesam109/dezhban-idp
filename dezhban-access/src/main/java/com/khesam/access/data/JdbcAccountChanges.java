package com.khesam.access.data;

import com.khesam.access.api.AccountChanges;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.sql.Types;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;

import static com.khesam.access.data.JdbcAccessPolicy.sql;

@Repository
class JdbcAccountChanges implements AccountChanges {
    private final NamedParameterJdbcTemplate jdbc;
    private final String receipt, suspension, insert;

    JdbcAccountChanges(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        receipt = sql("change-receipt");
        suspension = sql("support-suspension");
        insert = sql("record-change");
    }

    private MapSqlParameterSource key(Actor actor, UUID command) {
        return new MapSqlParameterSource().addValue("registration", actor.registration().toString())
                .addValue("actor", actor.subject().toString()).addValue("command", command.toString());
    }

    @Override
    public Optional<Recorded> find(Actor actor, UUID command) {
        return jdbc.query(receipt, key(actor, command), rows -> {
            if (!rows.next()) return Optional.empty();
            var input = new Command(command, UUID.fromString(rows.getString("TARGET_SUBJECT")),
                    rows.getLong("EXPECTED_VERSION"), Action.valueOf(rows.getString("ACTION_CODE")),
                    Reason.valueOf(rows.getString("REASON_CODE")));
            long version = rows.getLong("RESULT_VERSION");
            Long result = rows.wasNull() ? null : version;
            return Optional.of(new Recorded(input, new Receipt(UUID.fromString(rows.getString("ID")),
                    Outcome.valueOf(rows.getString("OUTCOME")), result)));
        });
    }

    @Override
    public boolean suspended(UUID target, long version, Instant cutoff) {
        if (cutoff == null) return false;
        var params = new MapSqlParameterSource().addValue("target", target.toString()).addValue("version", version)
                .addValue("cutoff", cutoff.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE);
        return Integer.valueOf(1).equals(jdbc.queryForObject(suspension, params, Integer.class));
    }

    @Override
    public void record(Actor actor, Command command, Receipt result, Instant cutoff) {
        var params = key(actor, command.id()).addValue("id", result.id().toString())
                .addValue("authenticated", actor.authenticatedAt().atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("client", actor.client()).addValue("revision", actor.revision())
                .addValue("grant", actor.grant().toString()).addValue("jti", actor.jti().toString())
                .addValue("target", command.target().toString()).addValue("action", command.action().name())
                .addValue("reason", command.reason().name()).addValue("expected", command.expectedVersion())
                .addValue("outcome", result.outcome().name()).addValue("version", result.version(), Types.NUMERIC)
                .addValue("cutoff", cutoff == null ? null : cutoff.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE);
        if (jdbc.update(insert, params) != 1) throw new IllegalStateException("Missing change audit");
    }
}
