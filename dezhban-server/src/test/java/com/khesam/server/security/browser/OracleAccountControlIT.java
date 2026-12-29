package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.AccountChanges;
import com.khesam.access.api.AccountChanges.*;
import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.api.Passwords;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.clients.api.ClientCategory;
import com.khesam.identity.api.*;
import com.khesam.server.application.AccountControl;
import com.khesam.server.security.admin.ControlIntrospector;
import com.khesam.server.security.authorization.TokenActivity;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.PlatformTransactionManager;

import javax.net.ssl.SSLContext;
import java.net.URI;
import java.net.http.*;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.Mockito.*;

class OracleAccountControlIT extends HttpsHardwareLab {
    private final String secret = UUID.randomUUID().toString();
    private JdbcTemplate owner;
    private Accounts accounts;
    private HardwareProvisioner provisioner;
    private HttpClient http;
    private String reader, writer;

    private String name() { return "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000); }

    private long operator(UUID subject, KeyPair pair, X509Certificate cert) throws Exception {
        long user = owner.queryForObject(sql("identity/next-user-id"), Long.class);
        owner.update(sql("identity/insert-account"), user, subject.toString(), "sokan" + user, "SOKAN_USER");
        owner.update(sql("identity/insert-profile"), user, "SOKAN_USER", name());
        owner.update(sql("identity/insert-primary-mobile"), user);
        accounts.activate(user, accounts.findById(user).orElseThrow().version());
        enroll(provisioner, subject, pair, cert);
        return user;
    }

    private String authorize(Browser browser, AuthorizationFixture panel, KeyPair key, X509Certificate cert)
            throws Exception {
        HttpResponse<String> result;
        if (key == null) result = browser.send(panel.request(), null);
        else {
            var fields = fields(panel.open(browser));
            result = browser.send("/sokan/login", fields + signed(company.sign(issue(browser, fields), key, cert)));
        }
        var code = code(browser.send(destination(result, "result"), null));
        var form = exchange(panel, code).replace("&client_id=" + panel.client, "");
        var issued = postToken(form, panel.client + ":" + secret);
        assertThat(issued.statusCode()).isEqualTo(200);
        return JSON.readTree(issued.body()).get("access_token").asString();
    }

    private HttpResponse<String> send(String operation, String bearer, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/admin/accounts/" + operation))
                .header("Content-Type", "application/x-www-form-urlencoded").timeout(Duration.ofSeconds(20));
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        var response = http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("set-cookie")).isEmpty();
        assertThat(response.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
        if (response.statusCode() != 200) assertThat(response.body()).isEmpty();
        return response;
    }

    private String command(AccountView target, boolean suspend) {
        return "subject=" + target.subject() + "&command=" + UUID.randomUUID() + "&version=" + target.version()
                + (suspend ? "&action=SUSPEND&reason=SECURITY_REVIEW" : "&action=RESTORE&reason=REVIEW_CLEARED");
    }

    private String change(String input, int status) throws Exception {
        var result = send("change", writer, input);
        assertThat(result.statusCode()).isEqualTo(status);
        return result.headers().firstValue("X-Request-Id").orElse(null);
    }

    private AccountView mobile(String name) {
        var at = Instant.parse("2025-01-01T00:00:00Z");
        return accounts.provisionMobile(new VerifiedMobileIdentity(name,
                new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", at, at));
    }

    private void lifecycle(Passwords passwords, TokenActivity tokens) throws Exception {
        String username = name();
        var pending = mobile(username);
        change(command(pending, false), 409);
        var user = accounts.activate(pending.id(), pending.version());
        passwords.enroll(user.id(), user.version(), PASSWORD);
        var client = new AuthorizationFixture(owner, user.id(), ClientCategory.FIRST_PARTY_MOBILE);
        try (var customer = new Browser()) {
            var login = customer.send("/login", form(client.open(customer), username, PASSWORD));
            var first = code(customer.send(destination(login, "result"), null));
            var jwt = JSON.readTree(postToken(exchange(client, first), null).body()).get("access_token").asString();
            assertThat(tokens.inspect(jwt, "urn:test:api")).isPresent();
            var unused = code(customer.send(destination(customer.send(client.request(), null), "result"), null));
            var current = accounts.findById(user.id()).orElseThrow();
            var query = "subject=" + user.subject();
            assertThat(send("lookup", reader, query).headers().firstValue("X-Account-Version"))
                    .contains(Long.toString(current.version()));
            assertThat(send("lookup", writer, query).statusCode()).isEqualTo(401);
            var suspend = command(current, true);
            assertThat(send("change", reader, suspend).statusCode()).isEqualTo(401);
            assertThat(send("change", null, suspend).statusCode()).isEqualTo(401);
            change(suspend + "&actor=" + user.subject(), 400);
            change(suspend.replace("SECURITY_REVIEW", "REVIEW_CLEARED"), 400);
            state = "DOWN";
            change(suspend, 503);
            state = "GOOD";
            var id = change(suspend, 200);
            assertThat(owner.queryForMap(sql("admin/change"), id)).containsEntry("OUTCOME", "APPLIED")
                    .containsEntry("ACTION_CODE", "SUSPEND").containsEntry("CLIENT_ID", controlClient);
            var held = accounts.findById(user.id()).orElseThrow();
            assertThat(held.enabled()).isFalse();
            assertThat(held.version()).isEqualTo(current.version() + 1);
            assertThat(tokens.inspect(jwt, "urn:test:api")).isEmpty();
            change(suspend.replace("SECURITY_REVIEW", "CUSTOMER_REQUEST"), 409);
            change(command(current, true), 409);
            change(command(held, false), 200);
            var restored = accounts.findById(user.id()).orElseThrow();
            assertThat(restored.enabled()).isTrue();
            assertThat(restored.notBefore()).isAfter(held.notBefore());
            assertThat(restored.version()).isEqualTo(held.version() + 1);
            assertThat(change(suspend, 200)).isEqualTo(id);
            assertThat(accounts.findById(user.id())).contains(restored);
            assertThat(tokens.inspect(jwt, "urn:test:api")).isEmpty();
            assertThat(postToken(exchange(client, unused), null).body()).contains("invalid_grant");
            assertThat(customer.send("/account", null).statusCode()).isEqualTo(303);
            var page = customer.send("/login", null);
            assertThat(customer.send("/login", form(page, username, PASSWORD)).statusCode()).isEqualTo(303);
            assertThat(customer.send("/account", null).statusCode()).isEqualTo(200);
            var independent = accounts.suspend(user.id(), restored.version());
            change(command(independent, false), 409);
        }
    }

    private void failureCases(ApplicationContext app) throws Exception {
        var initial = mobile(name());
        var user = accounts.activate(initial.id(), initial.version());
        var activity = app.getBean(TokenActivity.class);
        var tx = app.getBean(PlatformTransactionManager.class);
        var audit = app.getBean(AccountChanges.class);
        var service = app.getBean(AccountControl.class);
        var principal = new ControlIntrospector(activity, app.getBean(RegisteredClientRepository.class),
                controlClient).introspect(writer);
        TokenActivity.HardwareEvidence evidence = principal.getAttribute("control");
        var command = new Command(UUID.randomUUID(), user.subject(), user.version(), Action.SUSPEND, Reason.SECURITY_REVIEW);
        try {
            // Simulate the certificate status deadline passing between authentication and the locked check.
            var expired = new DefaultOAuth2AuthenticatedPrincipal(principal.getName(),
                    Map.of("control", new TokenActivity.HardwareEvidence(evidence.row(), Instant.EPOCH)),
                    List.copyOf(principal.getAuthorities()));
            SecurityContextHolder.getContext().setAuthentication(
                    UsernamePasswordAuthenticationToken.authenticated(expired, null, expired.getAuthorities()));
            var denied = service.execute(command);
            assertThat(denied.outcome()).isEqualTo(Outcome.DENIED);
            assertThat(owner.queryForMap(sql("admin/change"), denied.id().toString())).containsEntry("OUTCOME", "DENIED");
            assertThat(accounts.findById(user.id())).contains(user);

            SecurityContextHolder.getContext().setAuthentication(
                    UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
            // Hide the winning command for both reads. The real Oracle unique constraint rejects
            // this second payload after Hibernate flushes the suspension of a different target.
            var delayed = mock(AccountChanges.class, delegatesTo(audit));
            doReturn(Optional.empty(), Optional.empty()).doAnswer(delegatesTo(audit))
                    .when(delayed).find(any(), eq(command.id()));
            var other = mobile(name());
            var active = accounts.activate(other.id(), other.version());
            var collision = new Command(command.id(), active.subject(), active.version(), Action.SUSPEND, command.reason());
            var retry = new AccountControl(accounts, delayed, activity, tx).execute(collision);
            assertThat(retry.outcome()).isEqualTo(Outcome.CONFLICT);
            assertThat(accounts.findById(active.id())).contains(active);

            // Force a real audit constraint violation. The account must roll back with the insert.
            var broken = mock(AccountChanges.class, delegatesTo(audit));
            doAnswer(call -> {
                audit.record(call.getArgument(0), call.getArgument(1), call.getArgument(2), null);
                return null;
            }).when(broken).record(any(), any(), any(), any());
            var newCommand = new Command(UUID.randomUUID(), user.subject(), user.version(), command.action(), command.reason());
            assertThatThrownBy(() -> new AccountControl(accounts, broken, activity, tx).execute(newCommand))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("AAC_RESULT_CK");
            assertThat(accounts.findById(user.id())).contains(user);
        } finally {
            SecurityContextHolder.clearContext();
        }

        change(command(user, true), 200);
        var held = accounts.findById(user.id()).orElseThrow();
        assertThat(audit.suspended(user.subject(), held.version(), held.notBefore().minusNanos(1000))).isFalse();
        var profiles = app.getBean(Profiles.class);
        var contact = profiles.contacts(user.id()).getFirst();
        profiles.disableContact(user.id(), contact.id(), contact.version());
        change(command(held, false), 409);
        assertThat(accounts.findById(user.id())).contains(held);
    }

    private void race(String second) throws Exception {
        var initial = mobile(name());
        var active = accounts.activate(initial.id(), initial.version());
        var command = command(active, true);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> send("change", writer, command));
            var other = pool.submit(() -> send("change", second, command));
            assertThat(List.of(first.get().statusCode(), other.get().statusCode())).containsExactlyInAnyOrder(200, 409);
        }
        var held = accounts.findById(active.id()).orElseThrow();
        assertThat(held.version()).isEqualTo(active.version() + 1);
        var newer = accounts.invalidateEvidence(held.id(), held.version());
        change(command(newer, false), 409);
        assertThat(accounts.findById(held.id())).contains(newer);
    }

    @Test void controlRequiresItsOwnHardwareGrantAndNeverRevivesOldEvidence() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        format = Format.RAW_RSA;
        adminClient = "support-" + UUID.randomUUID();
        controlClient = "control-" + UUID.randomUUID();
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
             var operator = start(true); var app = start(false); var browser = new Browser(); var other = new Browser();
             var client = HttpClient.newBuilder().sslContext(tls).build()) {
            http = client;
            owner = migration.getBean(JdbcTemplate.class);
            accounts = app.getBean(Accounts.class);
            provisioner = operator.getBean(HardwareProvisioner.class);
            var runtime = app.getBean(JdbcTemplate.class);
            assertThat(runtime.queryForList(sql("admin/change-privileges"), String.class))
                    .containsExactlyInAnyOrder("ADMIN_ACCOUNT_CHANGE:INSERT", "ADMIN_ACCOUNT_CHANGE_RESULT:SELECT");
            assertThatThrownBy(() -> runtime.queryForList(sql("admin/change"), UUID.randomUUID().toString()))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> app.getBean(AccountControl.class).execute(new Command(
                    UUID.randomUUID(), UUID.randomUUID(), 1, Action.SUSPEND, Reason.CUSTOMER_REQUEST)))
                    .isInstanceOf(AuthenticationException.class);

            var actor = UUID.randomUUID();
            long user = operator(actor, company.token, company.leaf);
            var read = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, adminClient,
                    AuthorizationFixture.Support.READ);
            var write = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, controlClient,
                    AuthorizationFixture.Support.CONTROL);
            reader = authorize(browser, read, company.token, company.leaf);
            writer = authorize(browser, write, null, null);
            change(command(accounts.findById(user).orElseThrow(), true), 404);
            lifecycle(app.getBean(Passwords.class), app.getBean(TokenActivity.class));
            var key = TestCompanyToken.generate();
            var leaf = company.issue(key, false, Instant.now().plusSeconds(3600));
            long second = operator(UUID.randomUUID(), key, leaf);
            var grant = new ClassPathResource("access/operations/grant-role.sql");
            new NamedParameterJdbcTemplate(owner).update(grant.getContentAsString(UTF_8), Map.of(
                    "userId", second, "userType", "SOKAN_USER", "roleCode", write.role, "actor", "test-operator"));
            race(authorize(other, write, key, leaf));
            failureCases(app);
            write.loseRole();
            change(command(accounts.findById(user).orElseThrow(), true), 401);
            var guard = new ClassPathResource("db/changelog/access/017b-account-change/rollback/guard.sql");
            assertThatThrownBy(() -> owner.execute(guard.getContentAsString(UTF_8)))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-20171");
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
