package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.MobileAccountReads.*;
import com.khesam.server.application.AccountLookup;
import com.khesam.server.security.admin.SupportIntrospector;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.clients.api.ClientCategory;
import com.khesam.identity.api.Accounts;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.net.ssl.SSLContext;
import java.net.URI;
import java.net.http.*;
import java.nio.file.Files;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

class OracleAdminIT extends HttpsHardwareLab {
    private final UUID actor = UUID.randomUUID();
    private final UUID target = UUID.randomUUID();
    private final String clientSecret = UUID.randomUUID().toString();
    private JdbcTemplate owner;

    private String issueToken(Browser browser, AuthorizationFixture panel, boolean reuse) throws Exception {
        HttpResponse<String> result;
        if (reuse) result = browser.send(panel.request(), null);
        else {
            var fields = fields(panel.open(browser));
            result = browser.send("/sokan/login", fields + signed(company.sign(issue(browser, fields))));
        }
        var code = code(browser.send(AuthorizationFixture.destination(result, "result"), null));
        var form = exchange(panel, code).replace("&client_id=" + panel.client, "");
        var issued = postToken(form, panel.client + ":" + clientSecret);
        assertThat(issued.statusCode()).isEqualTo(200);
        assertThat(issued.body()).doesNotContain("refresh_token");
        return JSON.readTree(issued.body()).get("access_token").asString();
    }

    private HttpResponse<String> request(String token, String body, int expected, String... headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/admin/accounts/lookup"))
                .header("Content-Type", "application/x-www-form-urlencoded");
        if (token != null) request.header("Authorization", "Bearer " + token);
        if (headers.length > 0) request.headers(headers);
        try (var http = HttpClient.newBuilder().sslContext(tls).build()) {
            var response = http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(expected);
            assertThat(response.headers().firstValue("set-cookie")).isEmpty();
            assertThat(response.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            if (expected != 200) assertThat(response.body()).isEmpty();
            return response;
        }
    }

    private String lookup(String jwt, UUID subject, int status, String outcome) throws Exception {
        var response = request(jwt, "subject=" + subject, status);
        var id = response.headers().firstValue("X-Request-Id").orElseThrow();
        var row = owner.queryForMap(sql("admin/audit"), id);
        assertThat(row).containsEntry("ACTOR_SUBJECT", actor.toString()).containsEntry("CLIENT_ID", adminClient)
                .containsEntry("ACCESS_JTI", SignedJWT.parse(jwt).getJWTClaimsSet().getJWTID())
                .containsEntry("TARGET_SUBJECT", subject.toString()).containsEntry("OUTCOME", outcome);
        return response.body();
    }

    @Test void hardwareSessionToAuditedAccountLookup() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        format = Format.RAW_RSA;
        adminClient = "support-" + UUID.randomUUID();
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
             var operator = start(true); var app = start(false); var browser = new Browser()) {
            owner = migration.getBean(JdbcTemplate.class);
            var runtime = app.getBean(JdbcTemplate.class);
            assertThat(runtime.queryForList(sql("admin/privileges"), String.class)).containsExactly("INSERT");
            assertThatThrownBy(() -> runtime.queryForList(sql("admin/audit"), UUID.randomUUID().toString()))
                    .isInstanceOf(DataAccessException.class);
            var accounts = app.getBean(Accounts.class);
            long user = owner.queryForObject(sql("identity/next-user-id"), Long.class);
            owner.update(sql("identity/insert-account"), user, actor.toString(), "sokan" + user, "SOKAN_USER");
            owner.update(sql("identity/insert-profile"), user, "SOKAN_USER",
                    "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000));
            owner.update(sql("identity/insert-primary-mobile"), user);
            accounts.activate(user, accounts.findById(user).orElseThrow().version());
            enroll(operator.getBean(HardwareProvisioner.class), actor, company.token, company.leaf);
            long mobile = owner.queryForObject(sql("identity/next-user-id"), Long.class);
            owner.update(sql("identity/insert-account"), mobile, target.toString(), "mobile" + mobile, "MOBILE_USER");
            var support = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, clientSecret, adminClient, AuthorizationFixture.Support.READ);
            var body = "subject=" + target;
            request(null, body, 401);
            request("invalid", body, 401);
            var banking = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, clientSecret);
            request(issueToken(browser, banking, false), body, 401);
            request(null, body, 400, "Cookie", "__Host-DEZHBAN=" + browser.cookie());
            var other = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, clientSecret, null, AuthorizationFixture.Support.READ);
            request(issueToken(browser, other, true), body, 401);
            other.loseRole();
            var jwt = issueToken(browser, support, true);
            request(jwt, body, 400, "Authorization", "Bearer invalid");
            request(jwt, body + "&actor=" + target, 400);
            request(jwt, body + "&" + body, 400);
            request(jwt, "subject=0-0-0-0-0", 400);
            lookup(jwt, actor, 404, "NOT_FOUND");
            lookup(jwt, UUID.randomUUID(), 404, "NOT_FOUND");
            var empty = JSON.readTree(lookup(jwt, target, 200, "ALLOWED"));
            assertThat(empty.size()).isEqualTo(3);
            assertThat(empty.get("subject").asString()).isEqualTo(target.toString());
            assertThat(empty.get("enabled").asBoolean()).isFalse();
            assertThat(empty.get("roles").size()).isZero();
            var role = new AuthorizationFixture(owner, mobile, ClientCategory.FIRST_PARTY_MOBILE);
            assertThat(lookup(jwt, target, 200, "ALLOWED")).contains(role.role, "ACTIVE");
            role.loseRole();
            assertThat(lookup(jwt, target, 200, "ALLOWED")).contains(role.role, "DISABLED");
            var jdbc = new org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate(owner);
            var assignment = jdbc.queryForObject(sql("access/assignment-id"),
                    java.util.Map.of("userId", mobile, "roleCode", role.role), Long.class);
            var revoke = new ClassPathResource("access/operations/revoke-role.sql");
            jdbc.update(revoke.getContentAsString(UTF_8), java.util.Map.of(
                    "userId", mobile, "assignmentId", assignment, "actor", "test-operator"));
            assertThat(lookup(jwt, target, 200, "ALLOWED")).doesNotContain(role.role);
            state = "DOWN";
            request(jwt, body, 503);
            state = "GOOD";
            assertThat(postOAuth("revoke", "token=" + jwt, adminClient + ":" + clientSecret).statusCode()).isEqualTo(200);
            request(jwt, body, 401);
            var fresh = issueToken(browser, support, true);
            // Simulate permission withdrawal between bearer authentication and the read statement.
            Operator verified = new SupportIntrospector(app.getBean(TokenActivity.class),
                    app.getBean(RegisteredClientRepository.class), adminClient).introspect(fresh).getAttribute("operator");
            support.loseRole();
            var denied = UUID.randomUUID();
            var service = app.getBean(AccountLookup.class);
            assertThat(service.decide(denied, verified, target)).isEqualTo(new Decision(Outcome.DENIED, null, null));
            assertThat(owner.queryForMap(sql("admin/audit"), denied.toString())).containsEntry("OUTCOME", "DENIED");
            assertThatThrownBy(() -> service.decide(denied, verified, target)).isInstanceOf(DataAccessException.class);
            request(fresh, body, 401);
            var guard = new ClassPathResource("db/changelog/access/017a-account-read/rollback/guard.sql");
            assertThatThrownBy(() -> owner.execute(guard.getContentAsString(UTF_8)))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-20170");
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
