package com.khesam;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.clients.provisioning.ClientPublisher;
import com.khesam.clients.provisioning.ClientPublisher.Publication;
import org.junit.jupiter.api.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.clients.api.ClientCategory.*;
import static com.khesam.clients.provisioning.ClientPublisher.Withdrawal.*;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleClientsIT {
    private static final String CALLBACK = "https://app.example.org/callback";
    private final String secret = UUID.randomUUID().toString();
    private final String verifier = encode(secret);
    private NamedParameterJdbcTemplate owner, app;
    private ClientPublisher publisher;
    private RegisteredClientRepository clients;
    private ClientRegistry policies;
    private ConfigurableApplicationContext runtime;

    private static String encode(String secret) {
        return "{bcrypt}" + new BCryptPasswordEncoder(12).encode(secret);
    }

    @BeforeAll void start() throws IOException {
        var url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).startsWith("jdbc:oracle:thin:");
        var target = "--spring.datasource.url=" + url;
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", target)) {
            assertThat(migration.isActive()).isTrue();
        }
        var schema = new DriverManagerDataSource(url, "DEZHBAN", System.getenv("DEZHBAN_MIGRATION_PASSWORD"));
        owner = new NamedParameterJdbcTemplate(schema);
        String password = System.getenv("DEZHBAN_PUBLISH_PASSWORD");
        // Test fixture only. The operator component has no automatic fallback in deployment.
        publisher = new ClientPublisher(password == null ? schema :
                new DriverManagerDataSource(url, "DEZHBAN_PUBLISH", password), Clock.systemUTC());
        runtime = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=oracle-test", "--spring.main.web-application-type=none", target);
        app = runtime.getBean(NamedParameterJdbcTemplate.class);
        clients = runtime.getBean(RegisteredClientRepository.class);
        policies = runtime.getBean(ClientRegistry.class);
        assertThat(runtime.getBeansOfType(ClientPublisher.class)).isEmpty();
    }

    @AfterAll void close() {
        if (runtime != null) runtime.close();
    }

    private static String sql(String name) {
        String path = name.startsWith("access/") ? "oracle/" + name :
                name.startsWith("operations/") ? "clients/" + name : "oracle/clients/" + name;
        try {
            return new ClassPathResource(path + ".sql").getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private String scope(String mode) {
        var name = "fixture." + UUID.randomUUID();
        owner.update(sql("scope"), Map.of("scope", name, "mode", mode));
        if (mode.equals("DELEGATED")) {
            var permission = "READ_" + UUID.randomUUID().toString().replace("-", "").toUpperCase(Locale.ROOT);
            owner.update(sql("access/permission"), Map.of("permission", permission));
            owner.update(sql("access/link-scope"), Map.of("scope", name, "permission", permission));
        }
        return name;
    }

    private static Publication mobile(UUID id, long revision, Set<String> scopes, String redirect) {
        return new Publication(id, revision, "App-" + id, "Test app", FIRST_PARTY_MOBILE,
                "urn:test:api", "none", null, null, false, 90, 300, "self-contained", Set.of(redirect), scopes);
    }

    private static Publication machine(UUID id, long revision, String scope, String hash) {
        return new Publication(id, revision, "Provider-" + id, "Test provider", APPLICATION_PROVIDER,
                "urn:test:batch", "client_secret_basic", hash, OffsetDateTime.now(ZoneOffset.UTC).plusDays(1),
                null, null, 180, "reference", Set.of(), Set.of(scope));
    }

    private static void oracleError(int expected, org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOfSatisfying(DataAccessException.class, failure ->
                assertThat(failure.getCause()).isInstanceOfSatisfying(SQLException.class,
                        sql -> assertThat(sql.getErrorCode()).isEqualTo(expected)));
    }

    @Test void delegatedLookupMatchesExactIdentifiersAndCurrentScopes() {
        var id = UUID.randomUUID();
        String one = scope("DELEGATED"), two = scope("DELEGATED");
        var change = mobile(id, 0, Set.of(one, two), CALLBACK);
        assertThat(publisher.publish(change)).isOne();
        var client = clients.findByClientId(change.clientId());
        assertThat(client).isEqualTo(clients.findById(id.toString()));
        assertThat(clients.findByClientId(change.clientId().toLowerCase(Locale.ROOT))).isNull();
        assertThat(clients.findByClientId(id.toString())).isNull();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getTokenSettings().getAuthorizationCodeTimeToLive()).isEqualTo(Duration.ofSeconds(90));
        assertThat(client.getRedirectUris()).containsExactly(CALLBACK);
        assertThat(client.getClientSecret()).isNull();
        assertThat(client.getScopes()).containsExactlyInAnyOrder(one, two);
        assertThatThrownBy(() -> clients.save(client)).isInstanceOf(UnsupportedOperationException.class);
        owner.update(sql("disable"), Map.of("scope", one));
        assertThat(policies.active(change.clientId()).orElseThrow().scopes()).containsExactly(two);
        owner.update(sql("disable"), Map.of("scope", two));
        assertThat(clients.findById(id.toString())).isNull();
    }

    @Test void confidentialPanelStillRequiresPkceAndDoesNotInheritMachineAccess() {
        var id = UUID.randomUUID();
        var scopes = Set.of(scope("DELEGATED"));
        var change = new Publication(id, 0, "Sokan-" + id, "Test panel", SOKAN, "urn:test:panel",
                "client_secret_basic", verifier, OffsetDateTime.now(ZoneOffset.UTC).plusDays(1),
                false, 90, 300, "self-contained", Set.of(CALLBACK, CALLBACK + "/other"), scopes);
        publisher.publish(change);
        var client = clients.findByClientId(change.clientId());
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(client.getRedirectUris()).containsExactlyInAnyOrderElementsOf(change.callbacks());
        assertThat(policies.active(change.clientId()).orElseThrow().permitsMachineScopes(scopes)).isFalse();
    }

    @Test void delegatedPublicationRequiresRealPermissionsAndActiveScopes() {
        String unmapped = "empty." + UUID.randomUUID();
        owner.update(sql("scope"), Map.of("scope", unmapped, "mode", "DELEGATED"));
        var id = UUID.randomUUID();
        var change = mobile(id, 0, Set.of(unmapped, scope("DELEGATED")), CALLBACK);
        assertThatThrownBy(() -> publisher.publish(change)).isInstanceOf(IllegalArgumentException.class);
        assertThat(policies.identify(id)).isEmpty();
    }

    @Test void clientSecretProviderAuthenticatesWithReadOnlyRepositoryAndRetirementDestroysVerifier() {
        var id = UUID.randomUUID();
        var scope = scope("MACHINE");
        var change = machine(id, 0, scope, verifier);
        publisher.publish(change);
        var client = clients.findById(id.toString());
        assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(client.getRedirectUris()).isEmpty();
        assertThat(client.getTokenSettings().getAccessTokenFormat()).isEqualTo(OAuth2TokenFormat.REFERENCE);
        assertThat(client.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofSeconds(180));
        assertThat(client.toString() + change).doesNotContain(secret, verifier);
        var provider = new ClientSecretAuthenticationProvider(clients, new InMemoryOAuth2AuthorizationService());
        var request = new OAuth2ClientAuthenticationToken(change.clientId(),
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC, secret, Map.of("grant_type", "client_credentials"));
        assertThat(provider.authenticate(request).isAuthenticated()).isTrue();
        publisher.publish(machine(id, 1, scope, encode(UUID.randomUUID().toString())));
        assertThatThrownBy(() -> provider.authenticate(request)).isInstanceOf(OAuth2AuthenticationException.class);
        publisher.withdraw(id, 2, DISABLED);
        assertThat(clients.findByClientId(change.clientId())).isNull();
        assertThat(policies.identify(id).orElseThrow().status()).isEqualTo("DISABLED");
        publisher.publish(machine(id, 3, scope, verifier));
        assertThat(policies.active(change.clientId()).orElseThrow().notBefore()).isNotNull();
        publisher.withdraw(id, 4, RETIRED);
        assertThat(clients.findById(id.toString())).isNull();
        assertThat(policies.identify(id).orElseThrow().clientId()).isEqualTo(change.clientId());
        assertThat(owner.queryForObject(sql("assert-retired"), Map.of("id", id.toString()), Integer.class)).isOne();
        assertThatThrownBy(() -> publisher.publish(machine(id, 5, scope, verifier))).isInstanceOf(IllegalStateException.class);
    }

    @Test void machineAndHumanPrivilegesCannotBeMixedEvenByDirectSql() {
        var id = UUID.randomUUID();
        String service = scope("MACHINE"), delegated = scope("DELEGATED");
        publisher.publish(machine(id, 0, service, verifier));
        var input = Map.of("id", id.toString(), "scope", delegated);
        oracleError(2291, () -> owner.update(sql("split-mode"), input));
        oracleError(2290, () -> owner.update(sql("force-public"), input));
        oracleError(2290, () -> owner.update(sql("operations/add-redirect"),
                Map.of("id", id.toString(), "item", CALLBACK, "mode", "MACHINE")));
        oracleError(2290, () -> owner.update(sql("operations/add-grant"),
                Map.of("id", id.toString(), "item", "authorization_code", "mode", "MACHINE",
                        "nativeGrant", com.khesam.clients.api.ClientPolicy.NATIVE_GRANT)));
        oracleError(2291, () -> publisher.publish(mobile(UUID.randomUUID(), 0, Set.of(service), CALLBACK)));
        oracleError(2291, () -> publisher.publish(machine(id, 1, delegated, verifier)));
        var permission = "P_" + UUID.randomUUID().toString().replace("-", "").toUpperCase(Locale.ROOT);
        owner.update(sql("access/permission"), Map.of("permission", permission));
        oracleError(2291, () -> owner.update(sql("access/link-scope"), Map.of("scope", service, "permission", permission)));
        assertThat(clients.findById(id.toString()).getScopes()).containsExactly(service);
    }

    @Test void unsafeChangesRollBackAndFuturePartnerIsClosedEvenWhenMarkedActive() {
        var id = UUID.randomUUID();
        var scopes = Set.of(scope("DELEGATED"));
        publisher.publish(mobile(id, 0, scopes, CALLBACK));
        var key = Map.of("id", id.toString());
        oracleError(2290, () -> owner.update(sql("missing-code-ttl"), key));
        assertThatThrownBy(() -> publisher.publish(mobile(id, 1, scopes, "https://localhost/login")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(clients.findById(id.toString()).getRedirectUris()).containsExactly(CALLBACK);
        assertThat(policies.identify(id).orElseThrow().version()).isOne();
        owner.update(sql("force-partner"), key);
        assertThat(clients.findById(id.toString())).isNull();
        assertThat(policies.identify(id).orElseThrow().category()).isEqualTo(THIRD_PARTY_MOBILE);
    }

    @Test void concurrentCallbackReplacementsHaveOneWinnerAndWebCannotPublish() throws Exception {
        var id = UUID.randomUUID();
        var scopes = Set.of(scope("DELEGATED"));
        publisher.publish(mobile(id, 0, scopes, CALLBACK));
        var start = new CyclicBarrier(2);
        Callable<Boolean> publish = () -> {
            start.await(10, TimeUnit.SECONDS);
            try {
                publisher.publish(mobile(id, 1, scopes, CALLBACK + "/" + UUID.randomUUID()));
                return true;
            } catch (IllegalStateException changed) {
                assertThat(changed).hasMessageContaining("Registration changed");
                return false;
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var a = pool.submit(publish);
            var b = pool.submit(publish);
            assertThat(a.get(30, TimeUnit.SECONDS)).isNotEqualTo(b.get(30, TimeUnit.SECONDS));
        }
        assertThat(policies.identify(id).orElseThrow().version()).isEqualTo(2);
        assertThat(clients.findById(id.toString()).getRedirectUris()).hasSize(1).doesNotContain(CALLBACK);
        assertThat(app.queryForList(sql("privileges"), Map.of(), String.class)).hasSize(4).containsOnly("SELECT");
        assertThatThrownBy(() -> app.update(sql("operations/withdraw"),
                Map.of("id", id.toString(), "version", 2, "status", "RETIRED")))
                .isInstanceOfSatisfying(DataAccessException.class, failure ->
                        assertThat(failure.getCause()).isInstanceOfSatisfying(SQLException.class,
                                sql -> assertThat(sql.getErrorCode()).isIn(1031, 41900)));
    }
}
