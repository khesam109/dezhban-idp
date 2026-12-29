package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.clients.api.*;
import com.khesam.clients.provisioning.ClientPublisher;
import com.khesam.grants.api.*;
import com.khesam.grants.api.GrantStore.*;
import com.khesam.grants.api.RefreshStore.Owner;
import com.khesam.grants.operations.GrantRevoker;
import com.khesam.server.security.authorization.RefreshEligibility;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.clients.api.ClientCategory.SOKAN;
import static com.khesam.server.security.browser.AuthorizationFixture.CALLBACK;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.time.temporal.ChronoUnit.SECONDS;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleRefreshIT extends HttpsBrowserLab {
    private ConfigurableApplicationContext app;
    private JdbcTemplate audit;
    private GrantStore grants;
    private RefreshStore refresh;
    private TokenLifecycle tokens;
    private ConsentStore consent;
    private RefreshEligibility eligibility;
    private ClientRegistry clients;
    private ClientPublisher publisher;

    @BeforeAll void start() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        var target = "--spring.datasource.url=" + url;
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", target)) {
            assertThat(migration.isActive()).isTrue();
        }
        audit = new JdbcTemplate(new DriverManagerDataSource(url, "DEZHBAN", System.getenv("DEZHBAN_MIGRATION_PASSWORD")));
        publisher = new ClientPublisher(audit.getDataSource(), Clock.systemUTC());
        app = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=oracle-test", "--spring.main.web-application-type=none", target);
        grants = app.getBean(GrantStore.class);
        refresh = app.getBean(RefreshStore.class);
        eligibility = app.getBean(RefreshEligibility.class);
        clients = app.getBean(ClientRegistry.class);
        tokens = app.getBean(TokenLifecycle.class);
        consent = app.getBean(ConsentStore.class);
    }

    @AfterAll void stop() { if (app != null) app.close(); }

    private record Fixture(AuthorizationFixture client, Grant grant, String code, Owner owner) {
        @Override public String toString() { return "Fixture[redacted]"; }
    }

    private void publish(AuthorizationFixture client, boolean review) {
        var policy = clients.active(client.client).orElseThrow();
        publisher.publishRefresh(new ClientPublisher.Publication(policy.id(), policy.version(), client.client,
                "Lab", SOKAN, "urn:test:api", "client_secret_basic", "{bcrypt}$2a$12$" + "A".repeat(53),
                OffsetDateTime.now(ZoneOffset.UTC).plusDays(1), review, 90, 300, "self-contained",
                Set.of(CALLBACK), Set.of(client.scope)), new ClientPolicy.RefreshPolicy(900, 3600));
    }

    private Fixture fixture() throws Exception { return fixture(10, null); }

    // Only the owner seeds synthetic hardware evidence. All transitions run as DEZHBAN_APP.
    private Fixture fixture(int authAge, String notice) throws Exception {
        return fixture(authAge, notice, null);
    }

    private Fixture fixture(int authAge, String notice, Instant grantTime) throws Exception {
        var subject = randomUUID();
        audit.update(sql("access/new-user"), subject.toString(), subject.toString(), "SOKAN_USER");
        long user = audit.queryForObject(sql("access/user-id"), Long.class, subject.toString());
        audit.update(sql("authentication/insert"), user, "SOKAN_USER", "HARDWARE_TOKEN", "ACTIVE");
        long factor = audit.queryForObject(sql("refresh/factor"), Long.class, user);
        var client = new AuthorizationFixture(audit, user, SOKAN, randomUUID().toString());
        if (notice != null) audit.update(sql("grants/review-scope"), client.scope);
        publish(client, notice != null);
        var policy = clients.active(client.client).orElseThrow();
        assertThat(policy.version()).isEqualTo(2);
        // Publishing a policy in the lab cannot accidentally enable HTTP before 16B.
        assertThat(app.getBean(RegisteredClientRepository.class).findByClientId(client.client)).isNull();
        var attempt = randomUUID();
        var correlation = randomUUID();
        audit.update(sql("refresh/attempt"), attempt.toString(), user, factor, client.client, correlation.toString());
        audit.update(sql("refresh/session"), attempt.toString());
        var now = grantTime == null ? Instant.now().truncatedTo(SECONDS) : grantTime;
        var proof = new Proof(subject, user, factor, "HARDWARE_TOKEN", attempt, correlation, now.minusSeconds(authAge), false);
        var grant = new Grant(randomUUID(), policy.id(), client.client, 2, policy.audience(), proof, Set.of(client.scope),
                CALLBACK, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", now, now.plusSeconds(90));
        String code = randomUUID().toString();
        if (notice == null) grants.issue(grant, code);
        else {
            var scope = policy.catalog().get(client.scope);
            var terms = new ConsentStore.Terms(2, policy.name(), policy.audience(), notice,
                    Map.of(client.scope, new ConsentStore.Scope(scope.version(), scope.description())));
            var request = new ConsentStore.Request(new ConsentStore.Pair(subject, policy.id()), attempt, 0,
                    terms, grant.expires());
            consent.issue(new ConsentStore.Approval(request, grant.scopes(), false, null), grant, code, () -> true);
        }
        return new Fixture(client, grants.find(code).orElseThrow().grant(), code, new Owner(policy.id(), 2));
    }

    // Persistence fixtures stand in for the live status service exercised by OracleHardwareIT.
    private RefreshStore.Successor next() {
        return new RefreshStore.Successor(Instant.now().plusSeconds(30));
    }

    private Access jwt() {
        var now = Instant.now().truncatedTo(SECONDS);
        return new Access(randomUUID(), "test", now, now.plusSeconds(120));
    }

    private RefreshStore.Issued open(Fixture f, Access access) {
        return refresh.open(f.owner, f.grant, f.code, access, next(), eligibility).orElseThrow();
    }

    private Map<String, Object> state(Fixture f) throws Exception {
        return audit.queryForMap(sql("refresh/state"), f.grant.id().toString());
    }

    @Test void jwtNumericDateCanRepresentTheSameSecondAsAFractionalHardwareLogin() throws Exception {
        var second = Instant.now().truncatedTo(SECONDS).minusSeconds(1);
        var fixture = fixture(0, null, second.plusNanos(123_456_000));
        var earlier = new Access(randomUUID(), "test", second.minusSeconds(1), second.plusSeconds(120));
        assertThat(refresh.open(fixture.owner, fixture.grant, fixture.code, earlier, next(), eligibility)).isEmpty();
        var same = new Access(randomUUID(), "test", second, second.plusSeconds(120));
        assertThat(open(fixture, same).generation()).isZero();
    }

    @Test void overlapAndReplayOfAnOlderGeneration() throws Exception {
        var f = fixture();
        var a0 = jwt();
        assertThat(grants.redeem(f.grant.id(), f.code, a0)).isFalse();
        var expired = new RefreshStore.Successor(Instant.now().minusSeconds(1));
        assertThat(refresh.open(f.owner, f.grant, f.code, a0, expired, eligibility)).isEmpty();
        var r0 = open(f, a0);
        assertThat(r0.generation()).isZero();
        assertThat(r0.secret()).matches("[A-Za-z0-9_-]{43}");
        assertThat(r0.toString()).doesNotContain(r0.secret());
        var a1 = jwt();
        var r1 = refresh.rotate(f.owner, r0.secret(), a1, next(), eligibility).orElseThrow();
        assertThat(r1.generation()).isOne();
        assertThat(r1.secret()).isNotEqualTo(r0.secret());
        var r2 = refresh.rotate(f.owner, r1.secret(), jwt(), next(), eligibility).orElseThrow();
        assertThat(tokens.find(a0.jti()).orElseThrow().familyValid()).isTrue();
        assertThat(refresh.find(f.owner, r0.secret()).orElseThrow().spent()).isTrue();
        audit.update(sql("refresh/expire-spent"), f.grant.id().toString());
        assertThat(refresh.rotate(f.owner, r0.secret(), null, next(), eligibility)).isEmpty();
        assertThat(state(f)).containsEntry("REVOCATION_REASON", "REFRESH_REUSE");
        assertThat(tokens.find(a0.jti()).orElseThrow().familyValid()).isFalse();
        assertThat(tokens.find(a1.jti()).orElseThrow().familyValid()).isFalse();
        assertThat(refresh.rotate(f.owner, r2.secret(), jwt(), next(), eligibility)).isEmpty();
    }

    @Test void duplicateJtiRollsBackSpendAndNextDigest() throws Exception {
        var f = fixture();
        var a0 = jwt();
        var r0 = open(f, a0);
        assertThatThrownBy(() -> refresh.rotate(f.owner, r0.secret(), a0, next(), eligibility))
                .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-00001");
        assertThat(refresh.find(f.owner, r0.secret()).orElseThrow().spent()).isFalse();
        assertThat(refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility).orElseThrow().generation()).isOne();
    }

    @Test void concurrentPresentationCommitsOneSuccessorThenClosesIt() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            Callable<Optional<RefreshStore.Issued>> request = () -> {
                barrier.await(10, TimeUnit.SECONDS);
                return refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility);
            };
            var first = pool.submit(request);
            var second = pool.submit(request);
            var issued = List.of(first.get(), second.get()).stream().flatMap(Optional::stream).toList();
            assertThat(issued).hasSize(1);
            assertThat(refresh.find(f.owner, issued.getFirst().secret())).isEmpty();
        }
        var state = state(f);
        assertThat(((Number) state.get("GENERATIONS")).intValue()).isEqualTo(2);
        assertThat(((Number) state.get("REPLAYED_GENERATION")).intValue()).isZero();
        assertThat(state).containsEntry("REVOCATION_REASON", "REFRESH_REUSE");
    }

    @Test void individualRevocationAndOwnerIsolation() throws Exception {
        var f = fixture();
        var other = fixture();
        var a0 = jwt();
        var a1 = jwt();
        var r0 = open(f, a0);
        var r1 = refresh.rotate(f.owner, r0.secret(), a1, next(), eligibility).orElseThrow();
        var independent = open(other, jwt());
        refresh.revoke(other.owner, r1.secret());
        assertThat(refresh.rotate(other.owner, r0.secret(), jwt(), next(), eligibility)).isEmpty();
        assertThat(refresh.find(other.owner, r1.secret())).isEmpty();
        tokens.revoke(tokens.find(a0.jti()).orElseThrow(), f.owner.registration(), f.owner.revision());
        assertThat(tokens.find(a0.jti())).isEmpty();
        assertThat(tokens.find(a1.jti()).orElseThrow().familyValid()).isTrue();
        var r2 = refresh.rotate(f.owner, r1.secret(), jwt(), next(), eligibility).orElseThrow();
        refresh.revoke(f.owner, r2.secret());
        refresh.revoke(f.owner, r2.secret());
        assertThat(state(f)).containsEntry("REVOCATION_REASON", "CLIENT_REQUEST");
        assertThat(tokens.find(a1.jti()).orElseThrow().familyValid()).isFalse();
        assertThat(refresh.rotate(other.owner, independent.secret(), jwt(), next(), eligibility)).isPresent();
    }

    @Test void operatorRacingRotationAlwaysLeavesAClosedFamily() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        audit.update(sql("refresh/age-access"), f.grant.id().toString());
        var operator = new GrantRevoker(audit.getDataSource());
        var request = randomUUID();
        var reason = GrantRevoker.Reason.SECURITY_INCIDENT;
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var rotate = pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility);
            });
            barrier.await(10, TimeUnit.SECONDS);
            assertThat(operator.revoke(f.grant.id(), request, reason)).isEqualTo(GrantRevoker.Result.REVOKED);
            rotate.get().ifPresent(r -> assertThat(refresh.find(f.owner, r.secret())).isEmpty());
        }
        assertThat(operator.revoke(f.grant.id(), request, reason)).isEqualTo(GrantRevoker.Result.ALREADY_APPLIED);
        grants.replay(f.grant.id(), f.code);
        assertThat(state(f)).containsEntry("REVOCATION_REASON", "ADMIN_REVOKED");
    }

    @Test void verifiedCodeReplayClosesEveryGeneration() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        grants.replay(f.grant.id(), randomUUID().toString());
        var r1 = refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility).orElseThrow();
        grants.replay(f.grant.id(), f.code);
        assertThat(refresh.find(f.owner, r1.secret())).isEmpty();
        assertThat(state(f)).containsEntry("REVOCATION_REASON", "CODE_REUSE");
    }

    @Test void absoluteLimitUsesOriginalAuthenticationAndIdleExpiryIsExclusive() throws Exception {
        var f = fixture(3540, null);
        assertThat(refresh.open(f.owner, f.grant, f.code, jwt(), next(), eligibility)).isEmpty();
        var now = jwt();
        var deadline = f.grant.proof().authenticatedAt().plusSeconds(3600);
        var r0 = open(f, new Access(now.jti(), now.keyId(), now.issued(), deadline));
        assertThat(r0.expiresAt()).isEqualTo(deadline);
        assertThat(refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility)).isEmpty();
        var current = fixture();
        var live = open(current, jwt());
        audit.update(sql("refresh/expire-idle"), current.grant.id().toString());
        assertThat(refresh.rotate(current.owner, live.secret(), jwt(), next(), eligibility)).isEmpty();
        assertThat(refresh.find(current.owner, live.secret()).orElseThrow().spent()).isFalse();
    }

    @Test void rechecksLocalPolicyWithoutSpending() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        f.client.loseRole();
        assertThat(refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility)).isEmpty();
        assertThat(refresh.find(f.owner, r0.secret()).orElseThrow().spent()).isFalse();
        var stale = fixture();
        var token = open(stale, jwt());
        publish(stale.client, false);
        assertThat(refresh.rotate(stale.owner, token.secret(), jwt(), next(), eligibility)).isEmpty();
        var revised = new Owner(stale.owner.registration(), 3);
        assertThat(refresh.rotate(revised, token.secret(), jwt(), next(), eligibility)).isEmpty();
        var revoked = fixture();
        var last = open(revoked, jwt());
        audit.update(sql("refresh/revoke-factor"), revoked.grant.proof().authenticator());
        assertThat(refresh.rotate(revoked.owner, last.secret(), jwt(), next(), eligibility)).isEmpty();
    }

    @Test void requiresRenewalNoticeAndShowsOutstandingRightsBetweenJwts() throws Exception {
        var old = fixture(10, "delegation-v1");
        assertThat(refresh.open(old.owner, old.grant, old.code, jwt(), next(), eligibility)).isEmpty();
        var f = fixture(10, "renewal-v1");
        var r0 = open(f, jwt());
        audit.update(sql("refresh/age-access"), f.grant.id().toString());
        var proof = f.grant.proof();
        var relationship = consent.relationships(proof.subject()).getFirst();
        assertThat(relationship.outstanding()).isEqualTo(f.grant.scopes());
        assertThat(relationship.renewalUntil()).isEqualTo(r0.expiresAt());
        var a1 = jwt();
        var r1 = refresh.rotate(f.owner, r0.secret(), a1, next(), eligibility).orElseThrow();
        consent.disconnect(relationship.pair(), proof.attempt(), relationship.latest().version(), "renewal-v1");
        assertThat(tokens.find(a1.jti()).orElseThrow().consentValid()).isFalse();
        assertThat(refresh.rotate(f.owner, r1.secret(), jwt(), next(), eligibility)).isEmpty();
    }

    @Test void privilegesAndRollbackGuardProtectRetainedEvidence() throws Exception {
        var f = fixture();
        open(f, jwt());
        var runtime = app.getBean(JdbcTemplate.class);
        for (var operation : List.of("no-delete", "no-update")) {
            assertThatThrownBy(() -> runtime.execute(sql("refresh/" + operation)))
                    .isInstanceOf(DataAccessException.class)
                    // Oracle 19c uses the generic insufficient privileges code. Free names the privilege.
                    .hasMessageMatching("(?s).*ORA-(01031|41900|41901):.*");
        }
        var guard = new ClassPathResource("db/changelog/grants/016a-refresh/rollback/guard.sql");
        assertThatThrownBy(() -> audit.execute(guard.getContentAsString(UTF_8))).hasStackTraceContaining("ORA-20160");
    }

    @Test void maintenanceKeepsRenewableChainsAndPurgesExpiredChildrenInOrder() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        assertThat(refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility)).isPresent();
        String id = f.grant.id().toString();
        var script = Files.readString(Path.of("..", "db", "oracle", "phase-12-expired-grants.sql"));
        var block = script.substring(script.indexOf("BEGIN"), script.indexOf("\n/"));
        // Exercise the real maintenance cursor, including its locks, without committing any purge.
        var tx = new org.springframework.transaction.support.TransactionTemplate(
                new org.springframework.jdbc.support.JdbcTransactionManager(audit.getDataSource()));
        var ageCode = sql("grants/age");
        var ageAccess = sql("refresh/age-access");
        var ageTokens = sql("refresh/age-generations");
        var ageFamily = sql("refresh/age-family");
        var count = sql("grants/count");
        tx.executeWithoutResult(status -> {
            status.setRollbackOnly();
            audit.update(ageCode, id, id);
            audit.update(ageAccess, id);
            audit.execute(block);
            assertThat(audit.queryForObject(count, Integer.class, id)).isOne();
            assertThat(audit.update(ageTokens, id)).isEqualTo(2);
            assertThat(audit.update(ageFamily, id)).isOne();
            audit.execute(block);
            assertThat(audit.queryForObject(count, Integer.class, id)).isZero();
        });
    }

    @Test void rotationRechecksIdleDeadlineAfterTheCodeLockWait() throws Exception {
        var f = fixture();
        var r0 = open(f, jwt());
        String id = f.grant.id().toString();
        try (var pool = Executors.newSingleThreadExecutor();
             var blocker = audit.getDataSource().getConnection()) {
            blocker.setAutoCommit(false);
            var lock = new ClassPathResource("grants/lifecycle/lock-code.sql").getContentAsString(UTF_8);
            try (var statement = blocker.prepareStatement(lock.replace(":id", "?"));
                 var expire = blocker.prepareStatement(sql("refresh/expire-idle"))) {
                statement.setString(1, id);
                try (var rows = statement.executeQuery()) { assertThat(rows.next()).isTrue(); }
                var started = new CountDownLatch(1);
                var pending = pool.submit(() -> {
                    started.countDown();
                    return refresh.rotate(f.owner, r0.secret(), jwt(), next(), eligibility);
                });
                assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
                assertThatThrownBy(() -> pending.get(200, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
                expire.setString(1, id);
                assertThat(expire.executeUpdate()).isOne();
                blocker.commit();
                assertThat(pending.get()).isEmpty();
                assertThat(refresh.find(f.owner, r0.secret()).orElseThrow().spent()).isFalse();
            } finally {
                blocker.rollback();
            }
        }
    }

    @Test void digestAndOracleUniquenessAndCorruptMixedGrant() throws Exception {
        var f = fixture();
        var a0 = jwt();
        var r0 = open(f, a0);
        String id = f.grant.id().toString();
        assertThat(audit.queryForObject(sql("refresh/digest"), byte[].class, id))
                .isEqualTo(java.security.MessageDigest.getInstance("SHA-256").digest(r0.secret().getBytes(UTF_8)));
        assertThatThrownBy(() -> audit.update(sql("refresh/second-head"), id))
                .hasStackTraceContaining("REFRESH_TOKEN_UNSPENT_UX");
        // Simulate a bad legacy writer. The nullable composite key enforces one standalone
        // row per grant, but readers must also reject the mixed case. Leave no bad data.
        var insert = sql("refresh/standalone");
        var runtime = app.getBean(JdbcTemplate.class);
        app.getBean(org.springframework.transaction.support.TransactionTemplate.class).executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            assertThat(runtime.update(insert, randomUUID().toString(), id)).isOne();
            assertThat(tokens.find(a0.jti()).orElseThrow().familyValid()).isFalse();
            assertThatThrownBy(() -> runtime.update(insert, randomUUID().toString(), id))
                    .hasStackTraceContaining("ACCESS_GENERATION_UK");
        });
    }
}
