package com.khesam.authentication.application;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.*;

import static com.khesam.authentication.api.AuthenticatorException.Reason.*;
import static com.khesam.authentication.api.AuthenticatorMethod.*;
import static com.khesam.authentication.api.AuthenticatorStatus.*;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleAuthenticatorIT {
    private ConfigurableApplicationContext runtime;
    private AuthenticatorService service;
    private Accounts accounts;
    private JdbcTemplate jdbc;
    private TransactionTemplate transactions;

    @BeforeAll
    void start() {
        String url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).as("dedicated Oracle test service").startsWith("jdbc:oracle:thin:");
        String testUrl = "--spring.datasource.url=" + url;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", testUrl)) {
            assertThat(owner.isActive()).isTrue();
        }
        runtime = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=oracle-test", testUrl, "--spring.main.web-application-type=none");
        service = runtime.getBean(AuthenticatorService.class);
        accounts = runtime.getBean(Accounts.class);
        jdbc = runtime.getBean(JdbcTemplate.class);
        transactions = new TransactionTemplate(runtime.getBean(PlatformTransactionManager.class));
    }

    @AfterAll
    void close() {
        if (runtime != null) runtime.close();
    }

    @Test
    void disablingOneMethodInvalidatesOldEvidenceAndReactivationPreservesTheCutoff() {
        var user = mobile();
        var password = register(user, PASSWORD);
        var passkey = register(user, WEBAUTHN);
        var another = register(user, WEBAUTHN);
        assertThat(password.createdAt()).isNotNull();
        assertThat(password.modifiedAt()).isNull();
        assertThat(password.version()).isZero();
        var disabled = service.disable(user.id(), user.version(), password.id(), password.version());
        assertThat(disabled.status()).isEqualTo(DISABLED);
        assertThat(disabled.modifiedAt()).isAfterOrEqualTo(password.createdAt());
        assertThat(disabled.version()).isGreaterThan(password.version());
        assertThat(disabled.revokedAt()).isNull();
        var owner = reload(user);
        assertThat(owner.enabled()).isTrue();
        assertThat(owner.acceptsEvidenceAt(password.createdAt())).isFalse();
        assertThat(owner.acceptsEvidenceAt(owner.notBefore())).isTrue();
        rejected(PASSWORD_ALREADY_REGISTERED, () -> register(user, PASSWORD));
        rejected(INVALID_CREDENTIAL, () -> service.reenable(user.id(), disabled.id(), disabled.version(),
                WEBAUTHN, row -> true));
        rejected(INVALID_CREDENTIAL, () -> service.reenable(user.id(), disabled.id(), disabled.version(),
                PASSWORD, row -> false));
        var enabled = service.reenable(user.id(), disabled.id(), disabled.version(), PASSWORD, row -> true);
        assertThat(enabled.status()).isEqualTo(ACTIVE);
        assertThat(reload(user)).isEqualTo(owner);
        assertThat(service.list(user.id())).containsExactlyInAnyOrder(enabled, passkey, another);
    }

    @Test
    void credentialFailureRollsBackTheFlushedRegistrationAndPasswordReplacement() {
        var user = mobile();
        rejected(INVALID_CREDENTIAL, () -> service.register(user.id(), PASSWORD, row -> false));
        assertThat(service.list(user.id())).isEmpty();
        var old = register(user, PASSWORD);

        rejected(INVALID_CREDENTIAL, () -> transactions.executeWithoutResult(tx -> {
            service.revoke(user.id(), user.version(), old.id(), old.version());
            service.register(user.id(), PASSWORD, row -> false);
        }));
        assertThat(reload(user)).isEqualTo(user);
        assertThat(service.list(user.id())).containsExactly(old);

        transactions.executeWithoutResult(tx -> {
            var revoked = service.revoke(user.id(), user.version(), old.id(), old.version());
            assertThat(revoked.revokedAt()).isAfterOrEqualTo(old.createdAt());
            assertThat(register(user, PASSWORD).id()).isNotEqualTo(old.id());
        });
        assertThat(service.list(user.id())).extracting(AuthenticatorView::status)
                .containsExactlyInAnyOrder(REVOKED, ACTIVE);
        assertThat(reload(user).notBefore()).isNotNull();
    }

    @Test
    void rejectsWrongOwnerAndStaleVersionsAndKeepsRevocationTerminal() {
        var user = mobile();
        var other = mobile();
        var entry = register(user, WEBAUTHN);
        rejected(NOT_FOUND, () -> service.revoke(other.id(), other.version(), entry.id(), entry.version()));
        assertThat(reload(other)).isEqualTo(other);
        var changed = accounts.invalidateEvidence(user.id(), user.version());
        assertThatThrownBy(() -> service.disable(user.id(), user.version(), entry.id(), entry.version()))
                .isInstanceOfSatisfying(IdentityException.class,
                        ex -> assertThat(ex.reason()).isEqualTo(IdentityException.Reason.STALE_VERSION));
        var revoked = service.revoke(user.id(), changed.version(), entry.id(), entry.version());
        var owner = reload(user);
        rejected(STALE_VERSION, () -> service.reenable(user.id(), entry.id(), entry.version(), WEBAUTHN, row -> true));
        rejected(INVALID_TRANSITION, () -> service.reenable(user.id(), entry.id(), revoked.version(), WEBAUTHN, row -> true));
        rejected(INVALID_TRANSITION, () -> service.disable(user.id(), owner.version(), entry.id(), revoked.version()));
        assertThat(reload(user)).isEqualTo(owner);
        assertThat(service.list(user.id())).containsExactly(revoked);
    }

    @Test
    void onlyOneConcurrentPasswordRegistrationCommits() throws Exception {
        var user = mobile();
        var barrier = new CyclicBarrier(2);
        Callable<String> attempt = () -> {
            barrier.await(10, TimeUnit.SECONDS);
            try {
                register(user, PASSWORD);
                return "created";
            } catch (AuthenticatorException ex) {
                return ex.reason().name();
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var results = pool.invokeAll(List.of(attempt, attempt), 30, TimeUnit.SECONDS);
            assertThat(List.of(results.getFirst().get(), results.getLast().get()))
                    .containsExactlyInAnyOrder("created", "PASSWORD_ALREADY_REGISTERED");
        }
        assertThat(service.list(user.id())).hasSize(1);
    }

    @Test
    void revocationCommittedDuringReactivationCannotBeOverwritten() throws Exception {
        var user = mobile();
        var entry = register(user, WEBAUTHN);
        var disabled = service.disable(user.id(), user.version(), entry.id(), entry.version());
        var owner = reload(user);
        // Pause after the initial version check. A different transaction commits a
        // revocation before Hibernate flushes the original reactivation.
        try (var pool = Executors.newSingleThreadExecutor()) {
            assertThatThrownBy(() -> service.reenable(user.id(), entry.id(), disabled.version(), WEBAUTHN, row -> {
                var result = pool.submit(() -> service.revoke(user.id(), owner.version(), entry.id(), disabled.version()));
                try {
                    assertThat(result.get(10, TimeUnit.SECONDS).status()).isEqualTo(REVOKED);
                } catch (Exception failure) {
                    throw new AssertionError(failure);
                }
                return true;
            })).isInstanceOf(OptimisticLockingFailureException.class);
        }
        assertThat(service.list(user.id())).extracting(AuthenticatorView::status).containsExactly(REVOKED);
    }

    @Test
    void oracleEnforcesAccountPopulationAndRevocationEvenForDirectProvisioning() {
        transactions.executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            long id = jdbc.queryForObject(sql("identity/next-user-id"), Long.class);
            jdbc.update(sql("identity/insert-account"), id, UUID.randomUUID().toString(), "test" + id, "SOKAN_USER");
            var sokan = accounts.findById(id).orElseThrow();
            rejected(METHOD_NOT_ALLOWED, () -> register(sokan, PASSWORD));
            register(sokan, HARDWARE_TOKEN);
            register(sokan, HARDWARE_TOKEN);
            assertThat(service.list(id)).hasSize(2);
            String insert = sql("authentication/insert");
            constraint("AUTHENTICATOR_USER_FK", () -> jdbc.update(insert, id, "MOBILE_USER", "PASSWORD", "ACTIVE"));
            constraint("AUTHENTICATOR_METHOD10A_CHK", () -> jdbc.update(insert, id, "SOKAN_USER", "PASSWORD", "ACTIVE"));
            constraint("AUTHENTICATOR_METHOD10A_CHK", () -> jdbc.update(insert, id, "SOKAN_USER", "DEVICE_BOUND", "ACTIVE"));
            constraint("AUTHENTICATOR_REVOKED_CHK", () -> jdbc.update(insert, id, "SOKAN_USER", "HARDWARE_TOKEN", "REVOKED"));
            constraint("AUTHENTICATOR_REVOKED_CHK", () -> jdbc.update(sql("authentication/bad-revocation"),
                    service.list(id).getFirst().id()));
        });
    }

    @Test
    void runtimeCanNeitherTransferNorDeleteARegistration() {
        var user = mobile();
        var other = mobile();
        var password = register(user, PASSWORD);
        transactions.executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            insufficientPrivileges(() -> jdbc.update(sql("authentication/change-owner"), other.id(), password.id()));
            insufficientPrivileges(() -> jdbc.update(sql("authentication/change-method"), password.id()));
            insufficientPrivileges(() -> jdbc.update(sql("authentication/delete"), password.id()));
        });
    }

    private AccountView mobile() {
        String nationalId = "0" + ThreadLocalRandom.current().nextInt(100_000_000, 1_000_000_000);
        var details = new PersonalDetails("Synthetic", "User", LocalDate.of(1990, 1, 1));
        var verified = Instant.parse("2025-05-01T00:00:00Z");
        var user = accounts.provisionMobile(new VerifiedMobileIdentity(nationalId, details, "+12025550101",
                verified, verified));
        return accounts.activate(user.id(), user.version());
    }

    private AccountView reload(AccountView user) {
        return accounts.findById(user.id()).orElseThrow();
    }

    private AuthenticatorView register(AccountView user, AuthenticatorMethod method) {
        if (method == PASSWORD) {
            return runtime.getBean(Passwords.class).enroll(user.id(), reload(user).version(), "synthetic test password");
        }
        // Only the future passkey and hardware bindings are simulated.
        return service.register(user.id(), method, row -> true);
    }

    private void rejected(AuthenticatorException.Reason reason, Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(AuthenticatorException.class,
                failure -> assertThat(failure.reason()).isEqualTo(reason));
    }

    private void constraint(String name, Runnable action) {
        assertThatThrownBy(action::run).isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining(name);
    }

    private void insufficientPrivileges(Runnable action) {
        assertThatThrownBy(action::run).cause().isInstanceOfSatisfying(SQLException.class,
                error -> assertThat(error.getErrorCode()).isIn(1031, 41900));
    }

    private String sql(String name) {
        try {
            return new ClassPathResource("oracle/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
