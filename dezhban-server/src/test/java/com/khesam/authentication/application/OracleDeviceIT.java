package com.khesam.authentication.application;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.authentication.api.DeviceBound.*;
import com.khesam.authentication.domain.DeviceDenied;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.provisioning.ClientPublisher;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Stream;

import static com.khesam.authentication.domain.LoginReason.INELIGIBLE;
import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleDeviceIT {
    private static final String PASSWORD = "synthetic mobile passphrase";
    private static final UUID CLIENT = UUID.randomUUID();
    private static final String PUBLIC_ID = "mobile-" + CLIENT;
    private static final byte[] ROOT = random();
    private ConfigurableApplicationContext app;
    private DeviceBound service;
    private JdbcTemplate audit;
    private Accounts accounts;
    private String name;
    private AccountView account;
    private KeyPair installation;
    private UUID installationTag;
    private LabProfile profile;

    @TestConfiguration(proxyBeanMethods = false)
    static class Lab {
        // Phase 10A exercises only the device service. OracleNativeIT tests the real adapter with durable flows.
        @Bean @org.springframework.context.annotation.Primary
        DeviceBound.Clients fixtureClients(com.khesam.clients.api.ClientRegistry registry) {
            return (flow, at) -> registry.active(flow.context().oauthClientId())
                    .filter(p -> p.nativeEnabled() && p.id().equals(flow.registration())
                            && p.version() == flow.revision() && p.acceptsEvidenceAt(at)).isPresent();
        }

        @Bean LabProfile labProfile() { return new LabProfile(); }
    }

    // Test-only evidence binds the attestation nonce and exact key. It has no hardware assurance.
    static class LabProfile implements DeviceProfile {
        volatile boolean allowed = true;
        volatile Runnable duringAttestation;
        public String id() { return "test-only"; }
        public String version() { return "v1"; }
        public Platform platform() { return Platform.ANDROID; }
        public boolean trusted(byte[] anchor) { return allowed && Arrays.equals(anchor, ROOT); }
        public byte[] attest(byte[] evidence, byte[] challenge, PublicKey signingKey) {
            assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
            if (!Arrays.equals(evidence, fields("fixture", challenge, signingKey.getEncoded()))) {
                throw new DeviceDenied(INELIGIBLE);
            }
            if (duringAttestation != null) duringAttestation.run();
            return ROOT.clone();
        }
    }

    private static String sql(String name) throws java.io.IOException {
        return new ClassPathResource("oracle/device/" + name + ".sql").getContentAsString(StandardCharsets.UTF_8);
    }

    @BeforeAll void start() throws Exception {
        String url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).startsWith("jdbc:oracle:thin:");
        String target = "--spring.datasource.url=" + url;
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", target)) {
            assertThat(migration.isActive()).isTrue();
        }
        var schema = new DriverManagerDataSource(url, "DEZHBAN", System.getenv("DEZHBAN_MIGRATION_PASSWORD"));
        audit = new JdbcTemplate(schema);
        var jdbc = new NamedParameterJdbcTemplate(schema);
        var scope = "fixture." + CLIENT;
        var params = Map.of("scope", scope, "mode", "DELEGATED",
                "permission", "READ_" + CLIENT.toString().replace("-", "").toUpperCase(Locale.ROOT));
        for (String file : List.of("clients/scope", "access/permission", "access/link-scope")) {
            jdbc.update(new ClassPathResource("oracle/" + file + ".sql").getContentAsString(StandardCharsets.UTF_8), params);
        }
        new ClientPublisher(schema, Clock.systemUTC()).publish(new ClientPublisher.Publication(CLIENT, 0,
                PUBLIC_ID, "Fixture", ClientCategory.FIRST_PARTY_MOBILE, "urn:test:api", "none", null,
                null, false, 90, 300, "self-contained", Set.of("https://app.example.org/callback"), Set.of(scope)), true);
        app = new SpringApplicationBuilder(DezhbanApplication.class, Lab.class)
                .run("--spring.profiles.active=oracle-test", "--spring.main.web-application-type=none", target);
        accounts = app.getBean(Accounts.class);
        profile = app.getBean(LabProfile.class);
        service = app.getBean(DeviceBound.class);
    }

    @AfterAll void close() { if (app != null) app.close(); }

    @BeforeEach void customer() throws Exception {
        profile.allowed = true;
        profile.duringAttestation = null;
        installation = pair();
        installationTag = UUID.randomUUID();
        name = "0" + ThreadLocalRandom.current().nextInt(100_000_000, 1_000_000_000);
        var verified = Instant.parse("2025-01-01T00:00:00Z");
        var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550101", verified, verified));
        account = accounts.activate(initial.id(), initial.version());
        app.getBean(Passwords.class).enroll(account.id(), account.version(), PASSWORD);
    }

    private PasswordPrincipal password(SessionResults.Reason result) {
        var proof = app.getBean(PasswordLogin.class).authenticate(name, PASSWORD, context()).orElseThrow();
        app.getBean(SessionResults.class).record(proof, result);
        return proof;
    }

    private LoginContext context() { return new LoginContext(UUID.randomUUID(), PUBLIC_ID, random()); }

    private Handoff flow(PasswordPrincipal password) {
        return new Handoff("https://issuer.example.org", UUID.randomUUID(), CLIENT, 1, context(),
                Instant.now().plusSeconds(240), installationTag, encode(installation.getPublic().getEncoded()), profile.id(), password, encode(random()), profile.version());
    }

    private Handoff fresh() { return flow(password(SessionResults.Reason.CONTEXT_SAVED)); }

    private static KeyPair pair() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static String sign(KeyPair key, byte[] message) throws Exception {
        var signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key.getPrivate());
        signer.update(message);
        return encode(signer.sign());
    }

    private Enrollment data(Challenge challenge, KeyPair pair) {
        var spki = pair.getPublic().getEncoded();
        return new Enrollment(encode(spki), "My phone",
                encode(fields("fixture", fields("attest", challenge.transcript()), spki)));
    }

    private Response response(Challenge challenge, KeyPair key, Enrollment data) throws Exception {
        String transcript = challenge.transcript();
        var signature = sign(key, data == null ? fields("authenticate", transcript)
                : fields("enroll", transcript, key.getPublic().getEncoded()));
        var binding = sign(installation, fields("installation", transcript, signature,
                data == null ? "" : data.publicKey(), data == null ? "" : data.evidence(), data == null ? "" : data.label()));
        return new Response(challenge.id(), binding, signature);
    }

    private Device enroll(Handoff handoff, KeyPair key) throws Exception {
        Challenge challenge = service.enroll(handoff);
        var data = data(challenge, key);
        return service.confirm(handoff, response(challenge, key, data), data);
    }

    @Test void distinctDevicesAndScopedRevocation() throws Exception {
        var first = fresh();
        var a = enroll(first, pair());
        assertThatThrownBy(() -> service.enroll(first)).isInstanceOf(DeviceDenied.class);
        installation = pair();
        installationTag = UUID.randomUUID();
        var other = pair();
        var second = fresh();
        var b = enroll(second, other);
        assertThat(service.devices(second.password())).hasSize(2);
        var login = flow(null);
        var challenge = service.authenticate(login, a.handle());
        service.remove(second.password(), a.handle(), a.version());
        assertThatThrownBy(() -> service.authenticate(login, a.handle())).isInstanceOf(DeviceDenied.class);
        assertThat(accounts.findById(account.id())).contains(account);
        var next = service.authenticate(login, b.handle());
        var proof = service.verify(login, response(next, other, null));
        assertThat(proof.userId()).isEqualTo(account.id());
        assertThat(service.devices(second.password())).anyMatch(d -> d.handle().equals(b.handle()) && d.lastUsedAt() != null);
        assertThat(audit.queryForObject(sql("client"),
                String.class, next.id().toString())).isEqualTo(PUBLIC_ID);
        assertThat(audit.queryForObject(sql("sessions"),
                Integer.class, next.id().toString())).isZero();
        assertThat(challenge.id()).isNotEqualTo(next.id());
        service.reset(second.password());
        assertThatThrownBy(() -> service.authenticate(login, b.handle())).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> service.devices(second.password())).isInstanceOf(DeviceDenied.class);
        assertThat(audit.queryForObject(sql("events"),
                Integer.class, account.id())).isEqualTo(5);
    }

    @Test void savedPasswordAndCurrentTrustAreMandatory() throws Exception {
        var failed = flow(password(SessionResults.Reason.CONTEXT_SAVE_FAILED));
        assertThatThrownBy(() -> service.enroll(failed)).isInstanceOf(DeviceDenied.class);
        var good = fresh();
        var key = pair();
        var device = enroll(good, key);
        assertThatThrownBy(() -> enroll(fresh(), key)).isInstanceOf(DeviceDenied.class);
        assertThat(service.devices(good.password())).hasSize(1);
        var login = flow(null);
        var challenge = service.authenticate(login, device.handle());
        var response = response(challenge, key, null);
        profile.allowed = false;
        assertThatThrownBy(() -> service.verify(login, response)).isInstanceOf(DeviceDenied.class);
        profile.allowed = true;
        assertThatThrownBy(() -> service.verify(login, response)).isInstanceOf(DeviceDenied.class);
    }

    @Test void unboundRequestsCannotConsumeButWrongCredentialBurnsOneAttempt() throws Exception {
        var key = pair();
        var device = enroll(fresh(), key);
        var login = flow(null);
        var challenge = service.authenticate(login, device.handle());
        var correct = response(challenge, key, null);
        var forged = new Response(challenge.id(), correct.credentialSignature(), correct.credentialSignature());
        assertThatThrownBy(() -> service.verify(login, forged)).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> service.verify(flow(null), correct)).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> service.verify(login, response(challenge, pair(), null))).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> service.verify(login, correct)).isInstanceOf(DeviceDenied.class);
        assertThat(audit.queryForObject(sql("unattributed"),
                String.class, challenge.id().toString())).isEqualTo("INVALID_SIGNATURE");
    }

    @Test void staleClientRevisionAndReplacedPasswordCannotAuthorizeEnrollment() throws Exception {
        var original = fresh();
        var stale = new Handoff(original.issuer(), original.transaction(), CLIENT, 0, original.context(),
                original.deadline(), installationTag, original.installationSpki(), profile.id(), original.password(), original.requestDigest(), profile.version());
        assertThatThrownBy(() -> service.enroll(stale)).isInstanceOf(DeviceDenied.class);
        var challenge = service.enroll(original);
        var key = pair();
        var data = data(challenge, key);
        var response = response(challenge, key, data);
        app.getBean(Passwords.class).replace(account.id(), account.version(), original.password().authenticatorId(),
                0, "another synthetic passphrase");
        assertThatThrownBy(() -> service.confirm(original, response, data)).isInstanceOf(DeviceDenied.class);
    }

    @Test void substitutedAttestationIsTerminalAndNoKeyIsBound() throws Exception {
        var original = fresh();
        var challenge = service.enroll(original);
        var key = pair();
        var data = new Enrollment(encode(key.getPublic().getEncoded()), "Phone", encode(random()));
        var response = response(challenge, key, data);
        assertThatThrownBy(() -> service.confirm(original, response, data)).isInstanceOf(DeviceDenied.class);
        assertThat(service.devices(original.password())).isEmpty();
        assertThatThrownBy(() -> service.confirm(original, response, data)).isInstanceOf(DeviceDenied.class);
    }

    @Test void competingStartsAndClaimsHaveOnlyOneWinner() throws Exception {
        var flow = fresh();
        var key = pair();
        var challenge = race(() -> service.enroll(flow));
        var data = data(challenge, key);
        var signed = response(challenge, key, data);
        var device = race(() -> service.confirm(flow, signed, data));
        var login = flow(null);
        var response = response(service.authenticate(login, device.handle()), key, null);
        assertThat(race(() -> service.verify(login, response)).userId()).isEqualTo(account.id());
    }

    private static <T> T race(Callable<T> action) throws Exception {
        try (var pool = Executors.newFixedThreadPool(2)) {
            var barrier = new CyclicBarrier(2);
            Callable<T> compete = () -> {
                barrier.await(10, TimeUnit.SECONDS);
                try { return action.call(); } catch (DeviceDenied denial) { return null; }
            };
            var a = pool.submit(compete);
            var b = pool.submit(compete);
            var winners = Stream.of(a.get(20, TimeUnit.SECONDS), b.get(20, TimeUnit.SECONDS))
                    .filter(Objects::nonNull).toList();
            assertThat(winners).hasSize(1);
            return winners.getFirst();
        }
    }

    @Test void resetDuringAttestationDefeatsPendingEnrollment() {
        var flow = fresh();
        profile.duringAttestation = () -> service.reset(flow.password());
        assertThatThrownBy(() -> enroll(flow, pair())).isInstanceOf(DeviceDenied.class);
        assertThat(service.devices(fresh().password())).isEmpty();
    }

    @Test void committedRevocationWinsAgainstAnOverlappingValidSignature() throws Exception {
        var key = pair();
        var device = enroll(fresh(), key);
        var login = flow(null);
        var response = response(service.authenticate(login, device.handle()), key, null);
        var id = response.challenge().toString();
        var registry = app.getBean(Authenticators.class);
        var row = registry.list(account.id()).stream().filter(r -> r.method() == AuthenticatorMethod.DEVICE_BOUND)
                .findFirst().orElseThrow();
        var tx = new TransactionTemplate(app.getBean(PlatformTransactionManager.class));
        String claimed = sql("claimed");
        try (var pool = Executors.newSingleThreadExecutor()) {
            Future<Decision> signingIn = tx.execute(status -> {
                // Hold the account lock with the change uncommitted. A separate connection
                // still sees the ACTIVE key, and must be able to commit its claim independently.
                registry.revoke(account.id(), account.version(), row.id(), row.version());
                var future = pool.submit(() -> service.verify(login, response));
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (audit.queryForObject(claimed, Integer.class, id) == 0) {
                    assertThat(System.nanoTime()).isLessThan(deadline);
                    java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20));
                }
                assertThat(future.isDone()).isFalse();
                return future;
            });
            assertThatThrownBy(() -> signingIn.get(10, TimeUnit.SECONDS))
                    .isInstanceOf(ExecutionException.class).hasCauseInstanceOf(DeviceDenied.class);
        }
        assertThat(audit.queryForObject(sql("decision"), String.class, id)).isEqualTo("BLOCKED");
    }

    @Test void administrativeRevocationPreservesOtherEvidenceAndRestrictsRuntime() throws Exception {
        var key = pair();
        var device = enroll(fresh(), key);
        var login = flow(null);
        var response = response(service.authenticate(login, device.handle()), key, null);
        var registry = app.getBean(Authenticators.class);
        var row = registry.list(account.id()).stream().filter(r -> r.method() == AuthenticatorMethod.DEVICE_BOUND)
                .findFirst().orElseThrow();
        registry.revoke(account.id(), account.version(), row.id(), row.version());
        assertThat(accounts.findById(account.id())).contains(account);
        assertThatThrownBy(() -> service.verify(login, response)).isInstanceOf(DeviceDenied.class);
        var runtime = app.getBean(JdbcTemplate.class);
        for (String table : List.of("DEVICE_BOUND_EVENT", "LOGIN_SESSION_RESULT", "LOGIN_ATTEMPT")) {
            assertThatThrownBy(() -> runtime.queryForObject(sql(table), Integer.class))
                    .isInstanceOf(DataAccessException.class);
        }
    }
}
