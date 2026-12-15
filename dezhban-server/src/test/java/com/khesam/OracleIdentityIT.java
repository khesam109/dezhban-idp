package com.khesam;

import com.khesam.identity.api.*;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataIntegrityViolationException;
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

import static com.khesam.identity.api.IdentityException.Reason.*;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleIdentityIT {
    private static final PersonalDetails DETAILS = new PersonalDetails("Test", "User", LocalDate.of(1991, 5, 1));
    private static final Instant VERIFIED = Instant.parse("2025-05-01T00:00:00Z");

    private ConfigurableApplicationContext runtime;
    private Accounts accounts;
    private Profiles profiles;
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
        jdbc = runtime.getBean(JdbcTemplate.class);
        transactions = new TransactionTemplate(runtime.getBean(PlatformTransactionManager.class));
        accounts = runtime.getBean(Accounts.class);
        profiles = runtime.getBean(Profiles.class);
    }

    @AfterAll
    void close() {
        if (runtime != null) runtime.close();
    }

    private VerifiedMobileIdentity identity() {
        // Synthetic test data. No real verification request or outbound SMS.
        String nationalId = "0" + ThreadLocalRandom.current().nextInt(100_000_000, 1_000_000_000);
        return new VerifiedMobileIdentity(nationalId, DETAILS, "+12025550101", VERIFIED, VERIFIED);
    }

    private void rejected(IdentityException.Reason reason, Runnable operation) {
        assertThatThrownBy(operation::run).isInstanceOfSatisfying(IdentityException.class,
                e -> assertThat(e.reason()).isEqualTo(reason));
    }

    @Test
    void profileCorrectionsDoNotChangeAccountVersionOrRevalidateOldEvidence() {
        var input = identity();
        var account = accounts.provisionMobile(input);
        assertThat(account.enabled()).isFalse();
        assertThat(accounts.findByUsername(input.nationalId())).contains(account);
        assertThat(accounts.findBySubject(account.subject())).contains(account);
        var original = profiles.get(account.id());
        assertThat(original.nationalId()).isEqualTo(input.nationalId());
        assertThat(original.details()).isEqualTo(DETAILS);
        assertThat(original.identityVerifiedAt()).isEqualTo(VERIFIED);
        var corrected = new PersonalDetails("New", "Name", DETAILS.birthDate());
        rejected(MISSING_VERIFICATION, () -> profiles.correct(account.id(), original.version(), corrected, VERIFIED));
        var result = profiles.correct(account.id(), original.version(), corrected, VERIFIED.plusSeconds(1));
        assertThat(result.version()).isGreaterThan(original.version());
        assertThat(profiles.get(account.id()).details()).isEqualTo(corrected);
        assertThat(accounts.findById(account.id())).contains(account);
        rejected(STALE_VERSION, () -> profiles.correct(account.id(), original.version(), DETAILS, VERIFIED.plusSeconds(2)));

        var enabled = accounts.activate(account.id(), account.version());
        assertThat(enabled.enabled()).isTrue();
        rejected(STALE_VERSION, () -> accounts.suspend(account.id(), account.version()));
        var invalidated = accounts.invalidateEvidence(account.id(), enabled.version());
        assertThat(invalidated.acceptsEvidenceAt(VERIFIED)).isFalse();
        var disabled = accounts.suspend(account.id(), invalidated.version());
        var restored = accounts.activate(account.id(), disabled.version());
        assertThat(restored.notBefore()).isAfterOrEqualTo(invalidated.notBefore());
        assertThat(restored.acceptsEvidenceAt(VERIFIED)).isFalse();
    }

    @Test
    void primaryMobileCannotBeLostOrReplacedByUnverifiedData() {
        var account = accounts.provisionMobile(identity());
        long id = account.id();
        var current = profiles.contacts(id).getFirst();
        var enabled = accounts.activate(id, account.version());
        rejected(PRIMARY_MOBILE_REQUIRED, () -> profiles.disableContact(id, current.id(), current.version()));
        var added = profiles.addContact(id, ContactType.MOBILE, "+12025550102");
        assertThat(added.verifiedAt()).isNull();
        rejected(MISSING_VERIFICATION, () -> profiles.makePrimary(id, added.id(), added.version()));
        rejected(NOT_FOUND, () -> profiles.recordVerification(id + 1, added.id(), added.version(), VERIFIED));
        var verified = profiles.recordVerification(id, added.id(), added.version(), VERIFIED.plusSeconds(2));
        var promoted = profiles.makePrimary(id, verified.id(), verified.version());
        assertThat(profiles.contacts(id).stream().filter(ContactView::primary).toList()).containsExactly(promoted);
        var suspended = accounts.suspend(id, enabled.version());
        profiles.disableContact(id, promoted.id(), promoted.version());
        rejected(PRIMARY_MOBILE_REQUIRED, () -> accounts.activate(id, suspended.version()));
        rejected(DUPLICATE_CONTACT, () -> profiles.addContact(id, ContactType.MOBILE, current.value()));
    }

    @Test
    void provisioningParticipatesInOuterTransactionAndRequiresBothProofs() {
        var input = identity();
        rejected(MISSING_VERIFICATION, () -> accounts.provisionMobile(new VerifiedMobileIdentity(
                input.nationalId(), DETAILS, input.mobile(), VERIFIED, null)));
        transactions.executeWithoutResult(transaction -> {
            accounts.provisionMobile(input);
            transaction.setRollbackOnly();
        });
        assertThat(accounts.findByUsername(input.nationalId())).isEmpty();
    }

    @Test
    void onlyOneConcurrentProvisioningCanCommit() throws Exception {
        var input = identity();
        var barrier = new CyclicBarrier(2);
        Callable<String> attempt = () -> {
            barrier.await(10, TimeUnit.SECONDS);
            try {
                accounts.provisionMobile(input);
                return "created";
            } catch (IdentityException ex) {
                return ex.reason().name();
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var results = pool.invokeAll(List.of(attempt, attempt), 30, TimeUnit.SECONDS);
            assertThat(List.of(results.getFirst().get(), results.getLast().get()))
                    .containsExactlyInAnyOrder("created", "DUPLICATE_IDENTITY");
        }
        var account = accounts.findByUsername(input.nationalId()).orElseThrow();
        assertThat(profiles.contacts(account.id())).hasSize(1);
    }

    @Test
    void databaseChecksPopulationEvenWhenUsernamesDiffer() {
        var input = identity();
        var mobile = accounts.provisionMobile(input);
        transactions.executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            var panelId = insertAccount("SOKAN_USER");
            insertProfile(panelId, "SOKAN_USER", input.nationalId());
            assertThat(accounts.findById(panelId).orElseThrow().type()).isEqualTo(AccountType.SOKAN_USER);
            var other = insertAccount("MOBILE_USER");
            assertThatThrownBy(() -> insertProfile(other, "MOBILE_USER", input.nationalId()))
                    .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("USER_PROFILE_NATIONAL_ID_UK");
            assertThatThrownBy(() -> insertProfile(other, "SOKAN_USER", identity().nationalId()))
                    .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("USER_PROFILE_USER_FK");
            assertThatThrownBy(() -> jdbc.update(sql("insert-primary-mobile"), mobile.id()))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasMessageContaining("USER_CONTACT_PRIMARY_UK");
        });
    }

    @Test
    void runtimeCannotRewriteNationalIdEvenThroughDirectSql() {
        var account = accounts.provisionMobile(identity());
        transactions.executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            // 19c reports insufficient privileges. Newer Oracle releases can name the missing grant.
            assertThatThrownBy(() -> jdbc.update(sql("change-national-id"), identity().nationalId(), account.id()))
                    .cause().isInstanceOfSatisfying(SQLException.class,
                            error -> assertThat(error.getErrorCode()).isIn(1031, 41900));
        });
    }

    @Test
    void manuallyProvisionedSokanAccountNeedsProfileAndMobileButNotMobileVerification() {
        transactions.executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            long userId = insertAccount("SOKAN_USER");
            insertProfile(userId, "SOKAN_USER", identity().nationalId());
            jdbc.update(sql("insert-primary-mobile"), userId);
            var account = accounts.findByUsername("TEST" + userId).orElseThrow();
            assertThat(accounts.activate(userId, account.version()).enabled()).isTrue();
            assertThat(profiles.contacts(userId).getFirst().verifiedAt()).isNull();
        });
    }

    private String sql(String name) {
        try {
            return new ClassPathResource("oracle/identity/" + name + ".sql")
                    .getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private long insertAccount(String type) {
        long id = jdbc.queryForObject(sql("next-user-id"), Long.class);
        jdbc.update(sql("insert-account"), id, UUID.randomUUID().toString(), "test" + id, type);
        return id;
    }

    private void insertProfile(long id, String type, String nationalId) {
        jdbc.update(sql("insert-profile"), id, type, nationalId);
    }
}
