package com.khesam.authentication.application;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.authentication.data.repository.PasswordStore;
import com.khesam.authentication.data.entity.LoginAttemptEntity;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import com.khesam.authentication.security.PasswordAuthenticationProvider;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.concurrent.*;

import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OraclePasswordIT {
    private static final String PASSWORD = "sample موبایل 🔒 24";
    private static final String LEGACY = "{kc-pbkdf2-sha512-v1}210000$R3QkjEa58B4MySL3FfT4UA==$yzBkfLpA8fYs4kVTIu1Q6ri126gEwlt9NaLzp/TiA5RQfJA/xhNdFrjXQdgrDxD6uyFxgpeUnmgmXV2iGJF9/Q==";

    private ConfigurableApplicationContext owner;
    private ConfigurableApplicationContext runtime;
    private JdbcTemplate audit;
    private JdbcTemplate jdbc;
    private Accounts accounts;
    private Passwords passwords;
    private AuthenticatorService registry;
    private ProviderManager manager;
    private ObservedHashes hashes;
    private FaultInjectingStore faultStore;
    @TempDir static Path spool;
    @TempDir static Path restricted;

    @TestConfiguration(proxyBeanMethods = false)
    static class Timing {
        @Bean @Primary
        ObservedHashes observedHashes() { return new ObservedHashes(); }

        @Bean @Primary
        FaultInjectingStore faultStore(EntityManager em) { return new FaultInjectingStore(em); }
    }

    static class FaultInjectingStore extends PasswordStore {
        private int failuresRemaining;

        FaultInjectingStore(EntityManager em) { super(em); }

        // Set state through the repository proxy so it reaches the actual target.
        public void failNext(int count) {
            failuresRemaining = count;
        }

        @Override
        public void append(LoginAttemptEntity attempt) {
            super.append(attempt);
            if (failuresRemaining > 0) {
                failuresRemaining--;
                throw new IllegalStateException("Simulated audit failure");
            }
        }
    }

    // Pause only after the actual expensive comparison, before the decision transaction.
    static class ObservedHashes extends PasswordHashes {
        volatile Runnable afterMatch;

        @Override
        public boolean matches(String raw, String encoded) {
            assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
            boolean matched = super.matches(raw, encoded);
            Runnable hook = afterMatch;
            if (hook != null) hook.run();
            return matched;
        }
    }

    @BeforeAll
    void start() {
        String url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).as("dedicated Oracle test service").startsWith("jdbc:oracle:thin:");
        String testUrl = "--spring.datasource.url=" + url;
        owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", testUrl);
        audit = owner.getBean(JdbcTemplate.class);
        runtime = new SpringApplicationBuilder(DezhbanApplication.class, Timing.class)
                .run("--spring.profiles.active=oracle-test", testUrl, "--spring.main.web-application-type=none",
                        "--dezhban.audit.emergency-directory=" + spool,
                        "--dezhban.audit.restricted-directory=" + restricted);
        faultStore = runtime.getBean(FaultInjectingStore.class);
        jdbc = runtime.getBean(JdbcTemplate.class);
        accounts = runtime.getBean(Accounts.class);
        passwords = runtime.getBean(Passwords.class);
        registry = runtime.getBean(AuthenticatorService.class);
        hashes = runtime.getBean(ObservedHashes.class);
        manager = new ProviderManager(runtime.getBean(PasswordAuthenticationProvider.class));
    }

    @AfterEach
    void resetTiming() {
        faultStore.failNext(0);
        hashes.afterMatch = null;
    }

    @AfterAll
    void close() {
        if (runtime != null) runtime.close();
        if (owner != null) owner.close();
    }

    @Test
    void passwordEvidenceIsMinimalAndAValidMatchResetsTheGuard() {
        var user = enroll();
        var flow = new LoginContext(UUID.randomUUID(), "Mobile-A", new byte[32]);
        deny(user.name(), "incorrect", flow);
        assertThat(count(user)).isOne();
        var result = login(user.name(), PASSWORD, flow);
        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getCredentials()).isNull();
        assertThat(result.getName()).isEqualTo(user.account().subject().toString());
        var principal = (PasswordPrincipal) result.getPrincipal();
        assertThat(principal.authenticatorId()).isEqualTo(user.row().id());
        assertThat(result.getAuthorities()).extracting("authority")
                .containsExactly(FactorGrantedAuthority.PASSWORD_AUTHORITY);
        assertThat(count(user)).isZero();
        var rows = attempts(flow);
        assertThat(rows).extracting(row -> row.get("REASON_CODE")).containsExactly("WRONG_PASSWORD", "VERIFIED");
        assertThat(rows).allSatisfy(row -> assertThat(row.get("OAUTH_CLIENT_ID")).isEqualTo("Mobile-A"));
        assertThat(rows.getLast().get("ID")).isEqualTo(principal.attemptId().toString());
        assertThat((byte[]) rows.getLast().get("SOURCE_TAG")).hasSize(32);
    }

    @Test
    void aCallerRollbackCannotEraseFailuresAndChangingClientsCannotBypassTheLock() {
        var user = enroll();
        var first = new LoginContext(UUID.randomUUID(), "A", null);
        var second = new LoginContext(UUID.randomUUID(), "B", null);
        new TransactionTemplate(runtime.getBean(PlatformTransactionManager.class)).executeWithoutResult(tx -> {
            deny(user.name(), "incorrect", first);
            tx.setRollbackOnly();
        });
        for (int i = 0; i < 4; i++) deny(user.name(), "incorrect", second);
        var lock = guard(user).get("LOCKED_UNTIL");
        assertThat(lock).isNotNull();
        deny(user.name(), PASSWORD, first);
        assertThat(guard(user).get("LOCKED_UNTIL")).isEqualTo(lock);
        assertThat(count(user)).isEqualTo(5);
        assertThat(attempts(first)).extracting(row -> row.get("REASON_CODE")).containsExactly("WRONG_PASSWORD", "LOCKED");
        assertThat(accounts.findById(user.account().id())).contains(user.account());
    }

    @Test
    void unknownUsersAndDirectSignInsHaveAccurateAttributionAndRestrictedAuditAccess() {
        var flow = new LoginContext(UUID.randomUUID(), "Panel-B", null);
        deny("absent-" + UUID.randomUUID(), "incorrect", flow);
        var unknown = attempts(flow).getFirst();
        assertThat(unknown.get("OAUTH_CLIENT_ID")).isEqualTo("Panel-B");
        assertThat(unknown.get("USER_ID")).isNull();
        var user = enroll();
        var request = UsernamePasswordAuthenticationToken.unauthenticated(user.name(), PASSWORD);
        request.setDetails(Map.of("client_id", "forged"));
        var direct = (LoginContext) manager.authenticate(request).getDetails();
        assertThat(attempts(direct).getFirst().get("OAUTH_CLIENT_ID")).isNull();
        assertThatThrownBy(() -> jdbc.queryForList(sql("attempts"), flow.correlationId().toString()))
                .isInstanceOf(DataAccessException.class);
        assertThatThrownBy(() -> jdbc.update(sql("change-audit"), flow.correlationId().toString()))
                .isInstanceOf(DataAccessException.class);
    }

    @Test
    void keycloakUpgradeOccursOnlyAfterSuccessfulVerificationAndOnlyOnce() {
        var user = legacy();
        var flow = LoginContext.direct();
        var original = credential(user);
        deny(user.name(), "incorrect", flow);
        assertThat(credential(user)).isEqualTo(original);
        login(user.name(), PASSWORD, flow);
        var upgraded = credential(user);
        assertThat((String) upgraded.get("PASSWORD_HASH")).startsWith("{dezhban-argon2id-v1}");
        assertThat(upgraded.get("PASSWORD_SET_AT")).isEqualTo(original.get("PASSWORD_SET_AT"));
        assertThat(accounts.findById(user.account().id())).contains(user.account());
        assertThat(registry.list(user.account().id())).containsExactly(user.row());
        login(user.name(), PASSWORD, flow);
        assertThat(credential(user)).isEqualTo(upgraded);
        assertThat(attempts(flow)).extracting(row -> row.get("REASON_CODE"))
                .containsExactly("WRONG_PASSWORD", "UPGRADED", "VERIFIED");
    }

    @Test
    void simultaneousMatchesUpgradeOnceAndBothReceiveTheirOwnAuditOutcome() throws Exception {
        var user = legacy();
        var flow = LoginContext.direct();
        race(() -> login(user.name(), PASSWORD, flow));
        assertThat(attempts(flow)).extracting(row -> row.get("REASON_CODE"))
                .containsExactlyInAnyOrder("UPGRADED", "VERIFIED");
        assertThat(((Number) credential(user).get("VERSION")).longValue()).isOne();
    }

    @Test
    void simultaneousFailuresAtFourCountOnceAndBlockTheSecondDecision() throws Exception {
        var user = enroll();
        for (int i = 0; i < 4; i++) deny(user.name(), "incorrect", LoginContext.direct());
        var flow = LoginContext.direct();
        race(() -> deny(user.name(), "incorrect", flow));
        assertThat(count(user)).isEqualTo(5);
        assertThat(attempts(flow)).extracting(row -> row.get("REASON_CODE"))
                .containsExactlyInAnyOrder("WRONG_PASSWORD", "LOCKED");
    }

    @Test
    void revocationBetweenVerificationAndCommitWinsOverAnUpgrade() {
        var user = legacy();
        var flow = LoginContext.direct();
        hashes.afterMatch = () -> registry.revoke(user.account().id(), user.account().version(),
                user.row().id(), user.row().version());
        deny(user.name(), PASSWORD, flow);
        assertThat(attempts(flow).getFirst().get("REASON_CODE")).isEqualTo("STALE_PROOF");
        assertThat(jdbc.queryForList(sql("credential"), user.row().id())).isEmpty();
        assertThat(registry.list(user.account().id()).getFirst().status()).isEqualTo(AuthenticatorStatus.REVOKED);
    }

    @Test
    void passwordChangeReplacesRegistrationAndDeletesOldVerifier() {
        var user = enroll();
        var replacement = passwords.replace(user.account().id(), user.account().version(),
                user.row().id(), user.row().version(), "replacement test password");
        assertThat(replacement.id()).isNotEqualTo(user.row().id());
        assertThat(jdbc.queryForList(sql("credential"), user.row().id())).isEmpty();
        assertThat(accounts.findById(user.account().id()).orElseThrow().notBefore()).isNotNull();
        deny(user.name(), PASSWORD, LoginContext.direct());
        login(user.name(), "replacement test password", LoginContext.direct());
    }

    @Test
    void malformedOrMissingCredentialsAndMissingGuardFailClosed() {
        var user = enroll();
        var flow = LoginContext.direct();
        jdbc.update(sql("fixture"), "{noop}invalid", user.row().id());
        deny(user.name(), "invalid", flow);
        jdbc.update(sql("delete-credential"), user.row().id());
        deny(user.name(), PASSWORD, flow);
        assertThat(count(user)).isZero();
        var second = enroll();
        audit.update(sql("missing-guard"), second.account().id());
        deny(second.name(), PASSWORD, flow);
        assertThat(attempts(flow)).hasSize(3).allSatisfy(
                row -> assertThat(row.get("REASON_CODE")).isEqualTo("INVALID_CREDENTIAL"));
    }

    @Test
    void disablePreservesVerifierAndSuspensionStillWinsAfterReactivation() {
        var user = enroll();
        var disabled = registry.disable(user.account().id(), user.account().version(), user.row().id(), user.row().version());
        deny(user.name(), PASSWORD, LoginContext.direct());
        var current = accounts.findById(user.account().id()).orElseThrow();
        accounts.suspend(current.id(), current.version());
        passwords.reenable(current.id(), disabled.id(), disabled.version());
        deny(user.name(), PASSWORD, LoginContext.direct());
        assertThat(count(user)).isZero();
    }

    @Test
    void oracleRejectsWrongMethodAndDuplicateBindings() {
        var user = enroll();
        var passkey = registry.register(user.account().id(), AuthenticatorMethod.WEBAUTHN, row -> true);
        assertThatThrownBy(() -> jdbc.update(sql("attach"), passkey.id(), "PASSWORD"))
                .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("PASSWORD_CREDENTIAL_AUTH_FK");
        assertThatThrownBy(() -> jdbc.update(sql("attach"), passkey.id(), "WEBAUTHN"))
                .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("PASSWORD_CREDENTIAL_METHOD_CHK");
        assertThatThrownBy(() -> jdbc.update(sql("attach"), user.row().id(), "PASSWORD"))
                .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("PASSWORD_CREDENTIAL_PK");
    }

    @Test
    void auditOutageRollsBackUpgradeAndWritesOnlyAnUnconfirmedMarker() throws IOException {
        var user = legacy();
        var flow = LoginContext.direct();
        var original = credential(user);
        faultStore.failNext(2);
        assertThatThrownBy(() -> login(user.name(), PASSWORD, flow))
                .isInstanceOf(InternalAuthenticationServiceException.class);
        assertThat(credential(user)).isEqualTo(original);
        assertThat(attempts(flow)).isEmpty();
        try (var files = Files.list(spool)) {
            var markers = files.toList();
            assertThat(markers).hasSize(1);
            assertThat(Files.readString(restricted.resolve(markers.getFirst().getFileName())))
                    .isEqualTo(Files.readString(markers.getFirst()));
            assertThat(Files.readString(markers.getFirst()))
                    .contains("LOGIN_AUDIT_UNCONFIRMED", flow.correlationId().toString())
                    .doesNotContain(user.name(), PASSWORD, LEGACY);
        }
    }

    @Test
    void failedAuditInsertRollsBackCounterAndCommitsOneErrorInAFreshTransaction() {
        var user = enroll();
        var flow = LoginContext.direct();
        faultStore.failNext(1);
        assertThatThrownBy(() -> login(user.name(), "incorrect", flow))
                .isInstanceOf(InternalAuthenticationServiceException.class);
        assertThat(count(user)).isZero();
        assertThat(attempts(flow)).extracting(row -> row.get("REASON_CODE")).containsExactly("SYSTEM_ERROR");
    }

    private void race(Runnable login) throws Exception {
        var barrier = new CyclicBarrier(2);
        hashes.afterMatch = () -> {
            try {
                barrier.await(10, TimeUnit.SECONDS);
                hashes.afterMatch = null; // The loser of an upgrade race must verify once more.
            } catch (Exception failure) {
                throw new AssertionError(failure);
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var a = pool.submit(login);
            var b = pool.submit(login);
            a.get(30, TimeUnit.SECONDS);
            b.get(30, TimeUnit.SECONDS);
        }
    }

    private Authentication login(String name, String password, LoginContext flow) {
        var request = UsernamePasswordAuthenticationToken.unauthenticated(name, password);
        request.setDetails(flow);
        try {
            return manager.authenticate(request);
        } finally {
            assertThat(request.getCredentials()).isNull();
        }
    }

    private void deny(String name, String password, LoginContext flow) {
        assertThatThrownBy(() -> login(name, password, flow)).isInstanceOf(BadCredentialsException.class)
                .hasMessage("Authentication failed");
    }

    private record User(String name, AccountView account, AuthenticatorView row) {}

    private User legacy() {
        var user = enroll();
        // Offline import is Phase 05A. Only the verifier format is under test here.
        jdbc.update(sql("fixture"), LEGACY, user.row().id());
        return user;
    }

    private User enroll() {
        String name = "0" + ThreadLocalRandom.current().nextInt(100_000_000, 1_000_000_000);
        var details = new PersonalDetails("Synthetic", "Test", LocalDate.of(1990, 1, 1));
        var verified = Instant.parse("2025-05-01T00:00:00Z");
        var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name, details, "+12025550101", verified, verified));
        var active = accounts.activate(initial.id(), initial.version());
        return new User(name, active, passwords.enroll(active.id(), active.version(), PASSWORD));
    }

    private Map<String, Object> credential(User user) {
        return jdbc.queryForMap(sql("credential"), user.row().id());
    }

    private Map<String, Object> guard(User user) {
        return jdbc.queryForMap(sql("guard"), user.account().id());
    }

    private int count(User user) {
        return ((Number) guard(user).get("FAILED_COUNT")).intValue();
    }

    private List<Map<String, Object>> attempts(LoginContext flow) {
        return audit.queryForList(sql("attempts"), flow.correlationId().toString());
    }

    private String sql(String name) {
        try {
            return new ClassPathResource("oracle/passwords/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
