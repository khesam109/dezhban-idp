package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.data.JdbcClientReviews;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import com.khesam.clients.api.ClientReviews.*;
import com.khesam.clients.provisioning.ClientReviewPublisher;
import com.khesam.clients.provisioning.ClientReviewPublisher.*;
import com.khesam.identity.api.Accounts;
import com.khesam.server.security.authorization.TokenActivity;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import javax.net.ssl.SSLContext;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

class OracleClientAdministrationIT extends HttpsSupportLab {
    private final Map<UUID, Approval> approvals = new ConcurrentHashMap<>();
    private final UUID reviewer = UUID.randomUUID();
    private final Vault vault = new Vault();
    private ClientReviewPublisher publisher;
    private RegisteredClientRepository registry;
    private String manager;

    // Synthetic delivery outage leaves one staged generation. The retry must not rotate it again.
    static class Vault implements Secrets {
        final Map<UUID, Staged> versions = new ConcurrentHashMap<>();
        boolean down;
        String delivered;

        public Staged stage(UUID id, UUID registration, Instant expiry, Supplier<String> generate) {
            return versions.computeIfAbsent(id, key -> new Staged("version-" + key, generate.get()));
        }
        public void release(UUID id, UUID registration, String reference) {
            if (down) throw new IllegalStateException("delivery unavailable");
            assertThat(versions.get(id).reference()).isEqualTo(reference);
            delivered = versions.get(id).secret();
        }
        public void cancel(UUID id) { versions.remove(id); }
    }

    private String request(String body, int expected) throws Exception {
        var result = send("clients", manager, body);
        assertThat(result.statusCode()).as("client administration").isEqualTo(expected);
        assertThat(result.body()).doesNotContain("bcrypt", "credentialRef", "verifier", "authenticatedAt", "actor");
        return result.body();
    }

    private Ticket submit(String body) throws Exception {
        var ticket = JSON.readValue(request(body, 200), Ticket.class);
        assertThat(ticket.outcome()).isEqualTo("PENDING");
        approvals.put(ticket.id(), new Approval(ticket.id(), ticket.digest(), reviewer, "change-1", true, true, Instant.now().plusSeconds(120)));
        return ticket;
    }

    private String command(String client, UUID target, long version, String action) {
        return "command=" + UUID.randomUUID() + "&clientId=" + client + "&action=" + action
                + "&version=" + version + (target == null ? "" : "&target=" + target);
    }

    private void machine(UUID actor) throws Exception {
        String client = "provider-" + UUID.randomUUID();
        String scope = "machine." + UUID.randomUUID();
        var catalog = new NamedParameterJdbcTemplate(owner);
        catalog.update(sql("clients/scope"), Map.of("scope", scope, "mode", "MACHINE"));
        String settings = "&category=APPLICATION_PROVIDER&name=Merchant&audience=urn:test:api&tokenSeconds=180&scope=" + scope;
        String expiry = "&secretExpiresAt=" + Instant.now().plusSeconds(3600).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        String create = command(client, null, 0, "CREATE") + settings + expiry;
        assertThat(send("clients", reader, create).statusCode()).isEqualTo(401);
        request(create + "&secret=forbidden", 400);
        request(create.replace(client, managementClient), 403);
        request(create.replace("urn:test:api", "urn:dezhban:admin"), 403);
        var pending = submit(create);
        var id = pending.id();
        var target = pending.registration();
        assertThat(registry.findByClientId(client)).isNull();
        assertThat(JSON.readValue(request(create, 200), Ticket.class)).isEqualTo(pending);
        request(create.replace("Merchant", "Changed"), 409);
        var approval = approvals.get(id);
        approvals.put(id, new Approval(id, pending.digest(), actor, "self", true, true, Instant.now().plusSeconds(120)));
        assertThatThrownBy(() -> publisher.decide(id)).isInstanceOf(Protected.class);
        approvals.put(id, new Approval(id, "wrong", reviewer, "mismatch", true, true, Instant.now().plusSeconds(120)));
        assertThatThrownBy(() -> publisher.decide(id)).isInstanceOf(Protected.class);
        approvals.put(id, new Approval(id, pending.digest(), reviewer, "expired", true, true, Instant.EPOCH));
        assertThatThrownBy(() -> publisher.decide(id)).isInstanceOf(Protected.class);
        assertThat(vault.versions).isEmpty();
        approvals.put(id, approval);
        assertThat(publisher.inspect(id).request().input().profile().scopes()).containsExactly(scope);
        vault.down = true;
        assertThatThrownBy(() -> publisher.decide(id)).hasMessage("delivery unavailable");
        vault.down = false;
        var applied = publisher.decide(id);
        assertThat(applied.resultVersion()).isEqualTo("1");
        assertThat(vault.versions).hasSize(1);
        assertThat(JSON.readValue(request("status=" + id, 200), Ticket.class)).isEqualTo(applied);
        assertThat(request("lookup=" + target, 200)).contains(scope).doesNotContain(vault.delivered);
        var provider = new ClientSecretAuthenticationProvider(registry, new InMemoryOAuth2AuthorizationService());
        var old = new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                vault.delivered, Map.of("grant_type", "client_credentials"));
        assertThat(provider.authenticate(old).isAuthenticated()).isTrue();

        var edit = submit(command(client, target, 1, "REPLACE") + settings.replace("Merchant", "New"));
        var race = submit(command(client, target, 1, "DISABLE"));
        // Force a real Oracle insert failure after the registry and child collections changed.
        approvals.put(edit.id(), new Approval(edit.id(), edit.digest(), reviewer, "test-failure", true, true, Instant.now().plusSeconds(120)));
        owner.execute(sql("admin/fail-decision"));
        try {
            assertThatThrownBy(() -> publisher.decide(edit.id())).isInstanceOf(DataAccessException.class)
                    .hasStackTraceContaining("ACD_LAB_FAILURE");
        } finally {
            owner.execute(sql("admin/restore-decision"));
        }
        assertThat(registry.findByClientId(client).getClientName()).isEqualTo("Merchant");
        approvals.put(edit.id(), new Approval(edit.id(), edit.digest(), reviewer, "retry", true, true, Instant.now().plusSeconds(120)));
        assertThat(publisher.decide(edit.id()).resultVersion()).isEqualTo("2");
        assertThat(publisher.decide(race.id()).outcome()).isEqualTo("CONFLICT");
        assertThat(provider.authenticate(old).isAuthenticated()).isTrue();

        var rotate = submit(command(client, target, 2, "ROTATE") + expiry);
        assertThat(publisher.decide(rotate.id()).resultVersion()).isEqualTo("3");
        assertThatThrownBy(() -> provider.authenticate(old)).isInstanceOf(OAuth2AuthenticationException.class);
        var disable = submit(command(client, target, 3, "DISABLE"));
        assertThat(publisher.decide(disable.id()).resultStatus()).isEqualTo("DISABLED");
        assertThat(registry.findByClientId(client)).isNull();
        var recover = submit(command(client, target, 4, "REACTIVATE") + settings + expiry);
        assertThat(publisher.decide(recover.id()).resultVersion()).isEqualTo("5");
        assertThat(registry.findByClientId(client)).isNotNull();
        catalog.update(sql("access/disable-scope"), Map.of("scope", scope));
        assertThat(request("lookup=" + target, 200)).contains("unavailableScopes", scope);
        var retire = submit(command(client, target, 5, "RETIRE"));
        assertThat(publisher.decide(retire.id()).resultStatus()).isEqualTo("RETIRED");
        request(command(client, target, 6, "REACTIVATE") + settings + expiry, 409);
    }

    private void existingGrant(AuthorizationFixture business, Browser browser, TokenActivity tokens) throws Exception {
        var jwt = authorize(browser, business, null, null);
        assertThat(tokens.inspect(jwt, "urn:test:api")).isPresent();
        var result = browser.send(business.request(), null);
        var unused = code(browser.send(AuthorizationFixture.destination(result, "result"), null));
        var target = UUID.fromString(registry.findByClientId(business.client).getId());
        var edit = submit(command(business.client, target, 1, "REPLACE")
                + "&category=SOKAN&name=Edited&audience=urn:test:api&tokenSeconds=300&scope=" + business.scope
                + "&codeSeconds=90&consent=false&redirect=" + AuthorizationFixture.CALLBACK);
        assertThat(tokens.inspect(jwt, "urn:test:api")).isPresent();
        assertThat(publisher.decide(edit.id()).resultVersion()).isEqualTo("2");
        assertThat(tokens.inspect(jwt, "urn:test:api")).isEmpty();
        var exchange = exchange(business, unused).replace("&client_id=" + business.client, "");
        assertThat(postToken(exchange, business.client + ":" + secret).body()).contains("invalid_grant");
        // The panel session belongs to the operator. Other clients are unaffected.
        assertThat(tokens.inspect(authorize(browser, business, null, null), "urn:test:api")).isPresent();
    }

    private void delegated(String scope, AuthorizationFixture panel) throws Exception {
        var client = "mobile-" + UUID.randomUUID();
        var config = "&category=FIRST_PARTY_MOBILE&name=Mobile&audience=urn:test:api&tokenSeconds=180&scope="
                + scope + "&codeSeconds=90&consent=false&redirect=https://mobile.example.org/cb";
        var first = submit(command(client, null, 0, "CREATE") + config);
        var other = submit(command(client, null, 0, "CREATE") + config);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var a = pool.submit(() -> publisher.decide(first.id()).outcome());
            var b = pool.submit(() -> publisher.decide(other.id()).outcome());
            assertThat(List.of(a.get(), b.get())).containsExactlyInAnyOrder("APPLIED", "CONFLICT");
        }
        assertThat(registry.findByClientId(client).getRedirectUris()).containsExactly("https://mobile.example.org/cb");
        var rejected = submit(command("rejected-" + client, null, 0, "CREATE") + config);
        approvals.put(rejected.id(), new Approval(rejected.id(), rejected.digest(), reviewer, "no-exemption",
                true, false, Instant.now().plusSeconds(120)));
        assertThat(publisher.decide(rejected.id()).outcome()).isEqualTo("REJECTED");

        // Backdate only the synthetic submission clock. The deadline check runs on Oracle time.
        var old = new JdbcClientReviews(new NamedParameterJdbcTemplate(owner)) {
            @Override public Instant now() { return super.now().minusSeconds(86401); }
        };
        var original = publisher.inspect(first.id()).request();
        var input = new Command(UUID.randomUUID(), null, "expired-" + client, 0, Action.CREATE,
                original.input().profile(), null);
        var tx = new TransactionTemplate(new JdbcTransactionManager(owner.getDataSource()));
        var expired = tx.execute(status -> old.submit(new Boundary(managementClient, Set.of(adminClient)),
                original.actor(), input));
        approvals.put(expired.id(), new Approval(expired.id(), expired.digest(), reviewer, "late",
                true, true, Instant.now().plusSeconds(120)));
        assertThat(publisher.decide(expired.id()).outcome()).isEqualTo("EXPIRED");
        assertThat(registry.findByClientId(input.clientId())).isNull();

        var stale = submit(command("stale-" + client, null, 0, "CREATE") + config);
        assertThat(owner.update(sql("admin/advance-scope"), scope)).isOne();
        assertThat(publisher.decide(stale.id()).outcome()).isEqualTo("CONFLICT");
        var bad = submit(command("bad-" + client, null, 0, "CREATE") + config);
        owner.update(sql("admin/late-redirect"), bad.id().toString());
        assertThatThrownBy(() -> publisher.decide(bad.id())).isInstanceOf(Conflict.class);
        request("status=" + bad.id(), 409);
        var denied = submit(command("new-" + client, null, 0, "CREATE") + config);
        panel.loseRole();
        assertThat(publisher.decide(denied.id()).reason()).isEqualTo("AUTHORITY_LOST");
        request("status=" + denied.id(), 401);
    }

    @Test void onlyOfflineReviewChangesTheRegistry() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        format = Format.RAW_RSA;
        adminClient = "support-" + UUID.randomUUID();
        managementClient = "manage-" + UUID.randomUUID();
        certificate();
        company = new TestCompanyToken();
        Files.write(temp.resolve("root.der"), company.root.getEncoded());
        port = freePort();
        base = "https://127.0.0.1:" + port;
        var original = SSLContext.getDefault();
        var validator = validator();
        SSLContext.setDefault(tls);
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var operator = start(true); var app = start(false); var browser = new Browser();
             var client = HttpClient.newBuilder().sslContext(tls).build()) {
            http = client;
            owner = migration.getBean(JdbcTemplate.class);
            accounts = app.getBean(Accounts.class);
            registry = app.getBean(RegisteredClientRepository.class);
            provisioner = operator.getBean(HardwareProvisioner.class);
            assertThat(app.getBean(JdbcTemplate.class).queryForList(sql("admin/client-privileges"), String.class))
                    .containsExactlyInAnyOrder("ADMIN_CLIENT_REQUEST:SELECT", "ADMIN_CLIENT_REQUEST:INSERT",
                            "ADMIN_CLIENT_REQUEST_SCOPE:SELECT", "ADMIN_CLIENT_REQUEST_SCOPE:INSERT",
                            "ADMIN_CLIENT_REQUEST_REDIRECT:SELECT", "ADMIN_CLIENT_REQUEST_REDIRECT:INSERT",
                            "ADMIN_CLIENT_RESULT:SELECT", "OAUTH_CLIENT:SELECT");
            var password = System.getenv("DEZHBAN_PUBLISH_PASSWORD");
            var source = password == null ? owner.getDataSource() : new DriverManagerDataSource(url, "DEZHBAN_PUBLISH", password);
            publisher = new ClientReviewPublisher(source, Clock.systemUTC(),
                    new Boundary(managementClient, Set.of(adminClient)), approvals::get, vault);
            var actor = UUID.randomUUID();
            long user = operator(actor, company.token, company.leaf);
            var read = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, adminClient,
                    AuthorizationFixture.Support.READ);
            var panel = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, managementClient,
                    AuthorizationFixture.Support.CLIENTS);
            reader = authorize(browser, read, company.token, company.leaf);
            manager = authorize(browser, panel, null, null);
            machine(actor);
            var business = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret);
            existingGrant(business, browser, app.getBean(TokenActivity.class));
            delegated(business.scope, panel);
            var guard = new ClassPathResource("db/changelog/clients/017d-client-review/rollback/guard.sql");
            assertThatThrownBy(() -> owner.execute(guard.getContentAsString(UTF_8)))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-20174");
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
