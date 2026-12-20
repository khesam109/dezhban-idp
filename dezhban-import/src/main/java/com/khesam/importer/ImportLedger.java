package com.khesam.importer;

import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.Types;
import java.util.Optional;

import static com.khesam.importer.Snapshot.require;

@Repository
class ImportLedger {
    record Batch(long id, boolean open) {}
    private final JdbcTemplate db;

    ImportLedger(JdbcTemplate db) { this.db = db; }

    private enum Query {
        PRINCIPAL, NEXT_ID, FIND_BATCH, OPEN_BATCH, LOCK, PROCESSED, MAPPED, BIND, ITEM, RECONCILE, ORPHAN, CLOSE;

        final String sql;
        Query() {
            String name = name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
            try {
                sql = new ClassPathResource("sql/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
        }
    }

    Batch open(Snapshot snapshot) {
        require("DEZHBAN_IMPORT".equals(db.queryForObject(Query.PRINCIPAL.sql, String.class)));
        var source = snapshot.manifest;
        var found = db.query(Query.FIND_BATCH.sql, (rs, row) -> {
            require(rs.getLong("EXPECTED_ROWS") == source.rows());
            require(!"ABORTED".equals(rs.getString("STATUS")));
            return new Batch(rs.getLong("ID"), "OPEN".equals(rs.getString("STATUS")));
        }, source.source(), source.realmId(), snapshot.digest());
        if (!found.isEmpty()) return found.getFirst();

        long id = db.queryForObject(Query.NEXT_ID.sql, Long.class);
        // Oracle's unique indexes arbitrate two simultaneous open calls. A losing
        // process stops and can retry the same verified manifest after rollback.
        db.update(Query.OPEN_BATCH.sql, id, source.source(), source.realmId(), snapshot.digest(), source.rows());
        return new Batch(id, true);
    }

    private void lock(long batch) {
        require("OPEN".equals(db.queryForObject(Query.LOCK.sql, String.class, batch)));
    }

    boolean pending(long batch, long position) {
        lock(batch);
        return db.queryForObject(Query.PROCESSED.sql, Integer.class, batch, position) == 0;
    }

    Optional<String> mapping(Snapshot.Manifest source, RowPolicy.Candidate row) {
        var identity = row.identity();
        var details = identity.details();
        return db.queryForList(Query.MAPPED.sql, String.class, identity.nationalId(),
                Date.valueOf(details.birthDate()), identity.mobile(), details.firstName(), details.lastName(),
                source.source(), source.realmId(), row.id()).stream().findFirst();
    }

    void bind(long batch, Snapshot.Manifest source, String sourceId, long userId) {
        db.update(Query.BIND.sql, userId, batch, source.source(), source.realmId(), sourceId);
    }

    void record(long batch, long position, String sourceId, String outcome, RowPolicy.Reason reason) {
        db.update(Query.ITEM.sql, batch, position, new SqlParameterValue(Types.VARCHAR, sourceId), outcome,
                new SqlParameterValue(Types.VARCHAR, reason == null ? null : reason.name()));
    }

    String finish(long batch, long expected) {
        lock(batch);
        String report = db.queryForObject(Query.RECONCILE.sql, (rs, row) -> {
            // The positive, unique positions form exactly 1..N iff count and max both equal N.
            require(rs.getLong(1) == expected && rs.getLong(2) == expected);
            long applied = rs.getLong(3);
            long mapped = rs.getLong(4);
            long excluded = rs.getLong(5);
            long held = rs.getLong(6);
            require(applied + mapped + excluded + held == expected);
            require(applied == rs.getLong(7) && mapped == rs.getLong(8));
            return "RECONCILED batch=" + batch + " applied=" + applied + " mapped=" + mapped
                    + " excluded=" + excluded + " quarantined=" + held;
        }, batch);
        require(db.queryForObject(Query.ORPHAN.sql, Long.class, batch) == 0);
        require(db.update(Query.CLOSE.sql, batch) == 1);
        return report;
    }
}
