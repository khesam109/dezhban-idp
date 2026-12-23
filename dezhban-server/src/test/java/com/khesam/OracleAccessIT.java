package com.khesam;

import com.khesam.access.api.AccessPolicy;
import com.khesam.access.api.EffectiveAccess;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleAccessIT {
    private static final String MOBILE = "MOBILE_USER", PANEL = "SOKAN_USER";
    private static final String GRANT = "access/operations/grant-role", REVOKE = "access/operations/revoke-role";
    private static final String ACTOR = "fixture-operator";
    private ConfigurableApplicationContext runtime;
    private NamedParameterJdbcTemplate owner, writer, app;
    private AccessPolicy policy;

    @BeforeAll void start() {
        var url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).startsWith("jdbc:oracle:thin:");
        var target = "--spring.datasource.url=" + url;
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", target)) {
            assertThat(migration.isActive()).isTrue();
        }
        owner = new NamedParameterJdbcTemplate(new DriverManagerDataSource(url, "DEZHBAN",
                System.getenv("DEZHBAN_MIGRATION_PASSWORD")));
        // Only the disposable fixture may fall back to the owner. Production never writes assignments.
        String password = System.getenv("DEZHBAN_ASSIGN_PASSWORD");
        writer = password == null ? owner : new NamedParameterJdbcTemplate(
                new DriverManagerDataSource(url, "DEZHBAN_ASSIGN", password));
        runtime = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=oracle-test", "--spring.main.web-application-type=none", target);
        app = runtime.getBean(NamedParameterJdbcTemplate.class);
        policy = runtime.getBean(AccessPolicy.class);
    }

    @AfterAll void close() {
        if (runtime != null) runtime.close();
    }

    private static String sql(String name) {
        try {
            return new ClassPathResource((name.startsWith("access/") ? "" : "oracle/access/") + name + ".sql")
                    .getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void oracleError(int expected, org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOfSatisfying(DataAccessException.class, failure ->
                assertThat(failure.getCause()).isInstanceOfSatisfying(SQLException.class,
                        sql -> assertThat(sql.getErrorCode()).isEqualTo(expected)));
    }

    private static String code() {
        return "IT_" + UUID.randomUUID().toString().replace("-", "").toUpperCase(java.util.Locale.ROOT);
    }

    private final class Account {
        final UUID subject = UUID.randomUUID();
        final long id;
        final String type;
        final Instant proof = Instant.parse("2026-01-01T10:00:00.123456Z");

        Account(String type) {
            this.type = type;
            var input = Map.of("subject", subject.toString(), "userType", type);
            owner.update(sql("new-user"), input);
            id = owner.queryForObject(sql("user-id"), input, Long.class);
        }

        EffectiveAccess access() { return policy.evaluate(id, subject, proof); }

        Map<String, Object> grantInput(String role) {
            return Map.of("actor", ACTOR, "userId", id, "roleCode", role, "userType", type);
        }

        long grant(String role) {
            var input = grantInput(role);
            assertThat(writer.update(sql(GRANT), input)).isOne();
            return writer.queryForObject(sql("assignment-id"), input, Long.class);
        }

        int revoke(long assignment) {
            return writer.update(sql(REVOKE), Map.of("actor", ACTOR, "userId", id, "assignmentId", assignment));
        }
    }

    private String role(String type, String... permissions) {
        var role = code();
        owner.update(sql("role"), Map.of("roleCode", role, "userType", type));
        for (String p : permissions) {
            owner.update(sql("link-role"), Map.of("roleCode", role, "permission", p));
        }
        return role;
    }

    private String permission() {
        var code = code();
        owner.update(sql("permission"), Map.of("permission", code));
        return code;
    }

    private void scope(String name, String... permissions) {
        owner.update(sql("scope"), Map.of("scope", name));
        for (String p : permissions) {
            owner.update(sql("link-scope"), Map.of("scope", name, "permission", p));
        }
    }

    @Test void scopeRequiresEveryPermissionEvenIfOneIsDisabled() {
        var account = new Account(PANEL);
        String read = permission(), approve = permission();
        String support = role(PANEL, read), reviewer = role(PANEL, approve);
        String view = code() + ".read", both = view + ".approve";
        scope(view, read);
        scope(both, read, approve);
        scope(view + ".empty");
        scope(view + ".disabled", read);
        owner.update(sql("disable-scope"), Map.of("scope", view + ".disabled"));
        // Same spelling, different case and requirements. They must never be merged.
        var other = view.toLowerCase(java.util.Locale.ROOT);
        scope(other, approve);
        assertThat(account.access()).isEqualTo(EffectiveAccess.NONE);
        account.grant(support);
        assertThat(account.access().eligibleScopes()).containsExactly(view);
        account.grant(reviewer);
        var full = account.access();
        assertThat(full.permissions()).containsExactlyInAnyOrder(read, approve);
        assertThat(full.eligibleScopes()).containsExactlyInAnyOrder(view, both, other);
        owner.update(sql("disable-permission"), Map.of("permission", read));
        assertThat(account.access().eligibleScopes()).containsExactly(other);
        assertThat(account.access().permissions()).containsExactly(approve);
    }

    @Test void duplicatePathsSuspensionAndRegrantRespectCurrentStateAndHistory() {
        var user = new Account(MOBILE);
        String read = permission(), one = role(MOBILE, read), two = role(MOBILE, read);
        var first = user.grant(one);
        user.grant(two);
        assertThat(user.access().permissions()).containsExactly(read);
        assertThat(user.revoke(first)).isOne();
        assertThat(user.access().permissions()).containsExactly(read);
        owner.update(sql("role-status"), Map.of("roleCode", two, "status", "DISABLED"));
        assertThat(user.access()).isEqualTo(EffectiveAccess.NONE);
        owner.update(sql("role-status"), Map.of("roleCode", two, "status", "ACTIVE"));
        assertThat(user.access().permissions()).containsExactly(read);
        assertThat(user.grant(one)).isNotEqualTo(first);
        assertThat(user.revoke(first)).isZero();
        assertThat(writer.queryForObject(sql("history"), Map.of("actor", ACTOR, "userId", user.id),
                Integer.class)).isOne();
    }

    @Test void rechecksSubjectEnabledAndInclusiveCutoffInThePolicySnapshot() {
        var user = new Account(MOBILE);
        var read = permission();
        user.grant(role(MOBILE, read));
        var cutoff = user.proof.atOffset(ZoneOffset.UTC);
        owner.update(sql("cutoff"), Map.of("userId", user.id, "cutoff", cutoff));
        assertThat(user.access().permissions()).containsExactly(read);
        assertThat(policy.evaluate(user.id, user.subject, user.proof.minusNanos(1000))).isEqualTo(EffectiveAccess.NONE);
        assertThat(policy.evaluate(user.id, UUID.randomUUID(), user.proof)).isEqualTo(EffectiveAccess.NONE);
        owner.update(sql("suspend"), Map.of("userId", user.id));
        assertThat(user.access()).isEqualTo(EffectiveAccess.NONE);
    }

    @Test void compositeKeysLifecycleConstraintsAndReadOnlyRuntimeAreEnforced() {
        var user = new Account(MOBILE);
        var panelRole = role(PANEL);
        assertThat(writer.update(sql(GRANT), user.grantInput(panelRole))).isZero();
        var forged = new java.util.HashMap<>(user.grantInput(panelRole));
        forged.put("userType", PANEL);
        oracleError(2291, () -> writer.update(sql(GRANT), forged));
        var role = role(MOBILE);
        var blank = new java.util.HashMap<>(user.grantInput(role));
        blank.put("actor", " \t ");
        oracleError(2290, () -> writer.update(sql(GRANT), blank));
        var assignment = user.grant(role);
        oracleError(2290, () -> writer.update(sql("malformed-revoke"), Map.of("assignmentId", assignment)));
        assertThat(app.queryForList(sql("privileges"), Map.of(), String.class)).hasSize(6).containsOnly("SELECT");
        // The same missing UPDATE privilege yields ORA-01031 on 19c and ORA-41900 on newer Oracle versions.
        var request = Map.of("assignmentId", assignment, "userId", user.id, "actor", ACTOR);
        assertThatThrownBy(() -> app.update(sql(REVOKE), request))
                .isInstanceOfSatisfying(DataAccessException.class, failure ->
                        assertThat(failure.getCause()).isInstanceOfSatisfying(SQLException.class,
                                sql -> assertThat(sql.getErrorCode()).isIn(1031, 41900)));
        for (String invalid : new String[]{"openid", "offline_access", "invalid value", "*", "x/y", "۱"}) {
            oracleError(2290, () -> scope(invalid));
        }
    }

    @Test void concurrentGrantHasExactlyOneWinner() throws Exception {
        var user = new Account(PANEL);
        var input = user.grantInput(role(PANEL));
        var start = new CyclicBarrier(2);
        Callable<Integer> grant = () -> {
            start.await(10, TimeUnit.SECONDS);
            try {
                return writer.update(sql(GRANT), input);
            } catch (DataAccessException failure) {
                assertThat(failure.getCause()).isInstanceOfSatisfying(SQLException.class,
                        sql -> assertThat(sql.getErrorCode()).isEqualTo(1));
                return 0;
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(grant);
            var second = pool.submit(grant);
            assertThat(first.get(30, TimeUnit.SECONDS) + second.get(30, TimeUnit.SECONDS)).isOne();
        }
    }
}
