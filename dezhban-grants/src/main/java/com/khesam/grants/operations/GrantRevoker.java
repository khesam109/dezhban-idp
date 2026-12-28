package com.khesam.grants.operations;

import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.util.*;
import static com.khesam.grants.data.LifecycleSql.read;

/** Never registered as a web bean. Run on a named operator connection, with external job auditing. */
public final class GrantRevoker {
    public enum Reason { SECURITY_INCIDENT, USER_REQUEST, OPERATOR_CORRECTION }
    public enum Result { REVOKED, ALREADY_APPLIED, NO_CHANGE, NOT_FOUND }

    private final NamedParameterJdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final String lockFamily = com.khesam.grants.data.LifecycleSql.familyLock(), close = read("admin-family");
    private final String prior = read("prior"), target = read("target"), lockCode = read("lock-code"),
            lockToken = read("lock-token"), cancel = read("cancel"), consumed = read("code-state"),
            revoke = read("admin-token"), audit = read("audit");

    public GrantRevoker(DataSource operator) throws IOException {
        jdbc = new NamedParameterJdbcTemplate(operator);
        tx = new TransactionTemplate(new JdbcTransactionManager(operator));
    }

    private boolean applied(Map<String,String> p) {
        return jdbc.query(prior, p, rs -> {
            if (!rs.next()) return false;
            if (!p.get("id").equals(rs.getString("GRANT_ID")) || !p.get("reason").equals(rs.getString("REASON_CODE"))
                    || !rs.getString("OPERATOR_NAME").equals(rs.getString("CREATED_BY"))) {
                throw new IllegalArgumentException("Revocation request ID already used");
            }
            return true;
        });
    }

    public Result revoke(UUID grant, UUID request, Reason reason) {
        Map<String,String> p = new HashMap<>(Map.of("id", grant.toString(), "request", request.toString(),
                "reason", reason.name()));
        return tx.execute(status -> {
            if (applied(p)) return Result.ALREADY_APPLIED;
            var modes = jdbc.queryForList(target, p, String.class);
            if (modes.isEmpty()) return Result.NOT_FOUND;
            if (!"DEVICE_BOUND".equals(modes.getFirst())) {
                // Use the same first lock as redemption. An exchange may have committed during the wait.
                lock(lockCode, p);
                if (applied(p)) return Result.ALREADY_APPLIED;
                if (jdbc.update(cancel, p) == 1) return record(p, "CODE");
                if (!Boolean.TRUE.equals(jdbc.queryForObject(consumed, p, (rs, i) -> rs.getObject(1) != null)))
                    return Result.NO_CHANGE;
            }
            // The browser code lock also prevents a first issuance between lookup and audit.
            if (!jdbc.queryForList(lockFamily, p, String.class).isEmpty()) {
                if (applied(p)) return Result.ALREADY_APPLIED;
                if (jdbc.update(close, p) != 1) return Result.NO_CHANGE;
                return record(p, "FAMILY");
            }
            lock(lockToken, p);
            if (applied(p)) return Result.ALREADY_APPLIED;
            if (jdbc.update(revoke, p) != 1) return Result.NO_CHANGE;
            return record(p, "ACCESS_TOKEN");
        });
    }

    private void lock(String sql, Map<String,String> p) {
        if (jdbc.queryForList(sql, p, String.class).size() != 1)
            throw new IllegalStateException("Missing grant child");
    }

    private Result record(Map<String,String> p, String kind) {
        // Copy the database timestamp from the changed child. A failed insert rolls back both writes.
        p.put("target", kind);
        if (jdbc.update(audit, p) != 1) throw new IllegalStateException("Missing administrative evidence");
        return Result.REVOKED;
    }
}
