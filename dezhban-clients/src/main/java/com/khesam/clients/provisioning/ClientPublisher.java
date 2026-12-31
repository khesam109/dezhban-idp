package com.khesam.clients.provisioning;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy.RefreshPolicy;
import static com.khesam.clients.api.ClientPolicy.NATIVE_GRANT;
import com.khesam.clients.data.OracleClientRegistry;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Types;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * For an offline, reviewed deployment job only. Deliberately not a web bean. The operator owns
 * callback verification, API audience approval, secret delivery and the external change record.
 */
public final class ClientPublisher {
    private final NamedParameterJdbcTemplate jdbc;
    private final TransactionTemplate transactions;
    private final OracleClientRegistry registry;

    public ClientPublisher(DataSource operator, Clock clock) throws IOException {
        this(new NamedParameterJdbcTemplate(operator), new TransactionTemplate(new JdbcTransactionManager(operator)), clock);
    }

    // Reviewed publication joins the transaction that owns the request lock and final decision.
    ClientPublisher(NamedParameterJdbcTemplate jdbc, TransactionTemplate transactions, Clock clock) throws IOException {
        this.jdbc = jdbc;
        this.transactions = transactions;
        registry = new OracleClientRegistry(jdbc, clock);
    }

    /** Version zero creates a new registration. Supply the entire target configuration on every edit. */
    public record Publication(UUID id, long expectedVersion, String clientId, String name, ClientCategory category,
                              String audience, String method, String verifier, OffsetDateTime expiry, Boolean consent,
                              Integer codeSeconds, int tokenSeconds, String format, Set<String> callbacks, Set<String> scopes) {
        public Publication {
            Objects.requireNonNull(id);
            Objects.requireNonNull(category);
            if (expectedVersion < 0) throw new IllegalArgumentException("Invalid registration version");
            callbacks = Set.copyOf(callbacks);
            scopes = Set.copyOf(scopes);
        }

        @Override public String toString() {
            return "Publication[id=" + id + ", expectedVersion=" + expectedVersion + "]";
        }
    }

    public enum Withdrawal { DISABLED, RETIRED }

    public long publish(Publication change) {
        return publish(change, false);
    }

    /** Every publication replaces the full grant set. Native use requires deliberate renewal. */
    public long publish(Publication change, boolean enableNative) {
        return publish(change, enableNative, null);
    }

    public long publishAndroid(Publication change) {
        if (!"none".equals(change.method())) throw new IllegalArgumentException("Expected public Android client");
        return publish(change, true, new RefreshPolicy(900, 3600));
    }

    public long publishRefresh(Publication change, RefreshPolicy policy) {
        if (change.category() != ClientCategory.SOKAN || !"client_secret_basic".equals(change.method()))
            throw new IllegalArgumentException("Refresh requires a confidential Sokan backend");
        return publish(change, false, Objects.requireNonNull(policy));
    }

    private long publish(Publication change, boolean enableNative, RefreshPolicy refresh) {
        // Keep the new resource-server namespace disjoint. Existing registrations remain editable.
        if (change.expectedVersion() == 0 && change.clientId().startsWith("rs-")) {
            throw new IllegalArgumentException("Reserved resource-server prefix");
        }
        if (enableNative && !Boolean.FALSE.equals(change.consent())) {
            throw new IllegalArgumentException("Native grants require an explicit exemption");
        }
        if (enableNative && change.category() != ClientCategory.FIRST_PARTY_MOBILE) {
            throw new IllegalArgumentException("Only first-party mobile registrations may opt in");
        }
        boolean machine = change.category() == ClientCategory.APPLICATION_PROVIDER;
        String mode = machine ? "MACHINE" : "DELEGATED";
        String id = change.id().toString();
        var params = new MapSqlParameterSource()
                .addValue("id", id).addValue("version", change.expectedVersion())
                .addValue("android", enableNative && refresh != null ? 1 : 0)
                .addValue("clientId", change.clientId()).addValue("name", change.name())
                .addValue("category", change.category().name()).addValue("mode", mode)
                .addValue("method", change.method()).addValue("audience", change.audience())
                .addValue("verifier", change.verifier(), Types.VARCHAR)
                .addValue("expiry", change.expiry(), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("consent", change.consent() == null ? null : change.consent() ? 1 : 0, Types.INTEGER)
                .addValue("codeSeconds", change.codeSeconds(), Types.INTEGER)
                .addValue("tokenSeconds", change.tokenSeconds()).addValue("format", change.format());
        return transactions.execute(tx -> {
            if (change.expectedVersion() == 0) jdbc.update(sql("stage"), params);
            requireWinner(jdbc.update(sql("publish"), params));
            var regular = enableNative ? Set.of("authorization_code", NATIVE_GRANT)
                    : Set.of(machine ? "client_credentials" : "authorization_code");
            replace("grant", id, mode, regular);
            var grants = new java.util.HashSet<>(regular);
            if (refresh != null) grants.add("refresh_token");
            if (refresh != null) {
                jdbc.update(sql("add-refresh"), Map.of("id", id, "idle", refresh.idleSeconds(),
                        "absolute", refresh.absoluteSeconds()));
            }
            replace("redirect", id, mode, change.callbacks());
            replace("scope", id, mode, change.scopes());

            // Read our own uncommitted changes through the same eligibility checks as SAS. A disabled
            // or unmapped scope must roll the entire publication back, even if other scopes are usable.
            var result = registry.byId(id).orElseThrow(() -> new IllegalArgumentException("Unusable registration"));
            if (!Objects.equals(refresh, result.refresh())
                    || !result.grants().equals(grants) || !result.scopes().equals(change.scopes()) || !result.redirects().equals(change.callbacks())) {
                throw new IllegalArgumentException("Unusable scope or callback");
            }
            return result.version();
        });
    }

    public void withdraw(UUID id, long expectedVersion, Withdrawal status) {
        transactions.executeWithoutResult(tx -> requireWinner(jdbc.update(sql("withdraw"),
                Map.of("id", id.toString(), "version", expectedVersion, "status", status.name()))));
    }

    private void replace(String collection, String id, String mode, Set<String> items) {
        jdbc.update(sql("clear-" + collection), Map.of("id", id));
        String insert = sql("add-" + collection);
        for (String item : items) {
            jdbc.update(insert, Map.of("id", id, "mode", mode, "item", item, "nativeGrant", NATIVE_GRANT));
        }
    }

    private static void requireWinner(int count) {
        if (count != 1) throw new IllegalStateException("Registration changed, retired or missing");
    }

    private static String sql(String operation) {
        try {
            return new ClassPathResource("clients/operations/" + operation + ".sql")
                    .getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException missing) {
            throw new IllegalStateException("Missing provisioning statement", missing);
        }
    }
}
