package com.khesam.access.data;

import com.khesam.access.api.RoleChanges;
import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.access.api.AccountChanges.Outcome;
import org.springframework.jdbc.core.CallableStatementCallback;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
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
class JdbcRoleChanges implements RoleChanges {
    private final NamedParameterJdbcTemplate jdbc;
    private final String receipt, procedure, insert;

    JdbcRoleChanges(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        receipt = sql("role-receipt");
        procedure = sql("apply-role").strip();
        insert = sql("record-role");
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
                    rows.getLong("EXPECTED_VERSION"), rows.getString("ROLE_CODE"),
                    Action.valueOf(rows.getString("ACTION_CODE")), Reason.valueOf(rows.getString("REASON_CODE")),
                    number(rows, "EXPECTED_ASSIGNMENT_ID"));
            return Optional.of(new Recorded(input, new Receipt(UUID.fromString(rows.getString("ID")),
                    Outcome.valueOf(rows.getString("OUTCOME")), number(rows, "RESULT_VERSION"),
                    number(rows, "ASSIGNMENT_ID"))));
        });
    }

    private static Long number(java.sql.ResultSet rows, String column) throws java.sql.SQLException {
        long value = rows.getLong(column);
        return rows.wasNull() ? null : value;
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Mutation apply(Actor actor, Command command) {
        // Use the transaction-bound connection so a failed receipt also undoes the PL/SQL write.
        return jdbc.getJdbcOperations().execute(procedure, (CallableStatementCallback<Mutation>) call -> {
            call.setString(1, actor.subject().toString());
            call.setString(2, command.target().toString());
            call.setLong(3, command.expectedVersion());
            call.setString(4, command.role());
            call.setString(5, command.action().name());
            call.setObject(6, command.expectedAssignment(), Types.NUMERIC);
            call.registerOutParameter(7, Types.VARCHAR);
            call.registerOutParameter(8, Types.NUMERIC);
            call.registerOutParameter(9, Types.NUMERIC);
            call.registerOutParameter(10, Types.VARCHAR);
            call.execute();
            var outcome = Outcome.valueOf(call.getString(7));
            if (outcome != Outcome.APPLIED) return new Mutation(outcome, null, null, null);
            return new Mutation(outcome, call.getBigDecimal(8).longValueExact(),
                    call.getBigDecimal(9).longValueExact(), Mode.valueOf(call.getString(10)));
        });
    }

    @Override
    public void record(Actor actor, Command command, Receipt result, Instant cutoff, Mutation mutation) {
        var params = key(actor, command.id()).addValue("id", result.id().toString())
                .addValue("authenticated", actor.authenticatedAt().atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("client", actor.client()).addValue("revision", actor.revision())
                .addValue("grant", actor.grant().toString()).addValue("jti", actor.jti().toString())
                .addValue("target", command.target().toString()).addValue("action", command.action().name())
                .addValue("reason", command.reason().name()).addValue("expected", command.expectedVersion())
                .addValue("role", command.role()).addValue("previous", command.expectedAssignment(), Types.NUMERIC)
                .addValue("assignment", result.assignment(), Types.NUMERIC)
                .addValue("approved", mutation.approvedVersion(), Types.NUMERIC)
                .addValue("mode", mutation.mode() == null ? null : mutation.mode().name(), Types.VARCHAR)
                .addValue("outcome", result.outcome().name()).addValue("version", result.version(), Types.NUMERIC)
                .addValue("cutoff", cutoff == null ? null : cutoff.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE);
        if (jdbc.update(insert, params) != 1) throw new IllegalStateException("Missing role audit");
    }
}
