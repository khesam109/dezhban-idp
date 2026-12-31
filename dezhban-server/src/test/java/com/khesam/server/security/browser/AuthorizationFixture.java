package com.khesam.server.security.browser;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.provisioning.ClientPublisher;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;

/** Disposable PDB only. The web application still reads client and access policy as DEZHBAN_APP. */
final class AuthorizationFixture {
    static final String CALLBACK = "https://app.example.org/callback";
    private final UUID id = UUID.randomUUID();
    final String client;
    enum Support { READ, CONTROL, ROLES, CLIENTS }
    final String scope;
    final String role = "R_" + id.toString().replace("-", "").toUpperCase(Locale.ROOT);
    private final ClientPublisher operator;
    private final NamedParameterJdbcTemplate owner;
    private final ClientCategory category;

    AuthorizationFixture(JdbcTemplate audit, long user, ClientCategory category) throws IOException {
        this(audit, user, category, null);
    }

    AuthorizationFixture(JdbcTemplate audit, long user, ClientCategory category, String secret) throws IOException {
        this(audit, user, category, secret, null);
    }

    AuthorizationFixture(JdbcTemplate audit, long user, ClientCategory category, String secret, String clientId) throws IOException {
        this(audit, user, category, secret, clientId, null);
    }

    AuthorizationFixture(JdbcTemplate audit, long user, ClientCategory category, String secret, String clientId,
                         Support operation) throws IOException {
        boolean support = operation != null;
        scope = switch (operation) {
            case READ -> "dezhban.accounts.read";
            case CONTROL -> "dezhban.accounts.control";
            case ROLES -> "dezhban.roles.manage";
            case CLIENTS -> "dezhban.clients.manage";
            case null -> "fixture." + id;
        };
        var permission = switch (operation) {
            case READ -> "MOBILE_ACCOUNT_READ";
            case CONTROL -> "MOBILE_ACCOUNT_CONTROL";
            case ROLES -> "MOBILE_ROLE_MANAGE";
            case CLIENTS -> "OAUTH_CLIENT_MANAGE";
            case null -> "P_" + role;
        };
        client = clientId == null ? "app-" + id : clientId;
        this.category = category;
        operator = new ClientPublisher(audit.getDataSource(), Clock.systemUTC());
        owner = new NamedParameterJdbcTemplate(audit);
        var params = Map.of("scope", scope, "roleCode", role, "permission", permission,
                "actor", "test-operator", "userId", user, "userType", category == ClientCategory.SOKAN ? "SOKAN_USER" : "MOBILE_USER");
        if (support) {
            for (String file : List.of("refresh/permission", "admin/scope", "refresh/link-scope"))
                owner.update(sql("oracle/" + file), params);
        }
        for (String file : support ? List.of("role", "link-role")
                : List.of("permission", "scope", "link-scope", "role", "link-role")) {
            owner.update(sql("oracle/access/" + file), params);
        }
        assertThat(owner.update(sql("access/operations/grant-role"), params)).isOne();
        if (secret == null) publish(0);
        else confidential(secret, support ? "urn:dezhban:admin" : "urn:test:api");
    }

    private static String sql(String path) throws IOException {
        return new ClassPathResource(path + ".sql").getContentAsString(StandardCharsets.UTF_8);
    }

    void publish(long version) { publish(version, false); }

    void publish(long version, boolean nativeEnabled) {
        operator.publish(new ClientPublisher.Publication(id, version, client, "Lab", category, "urn:test:api",
                "none", null, null, false, 90, 300, "self-contained", Set.of(CALLBACK), Set.of(scope)), nativeEnabled);
    }

    void requireConsent() throws IOException {
        owner.update(sql("oracle/grants/review-scope"), Map.of("scope", scope));
        operator.publish(new ClientPublisher.Publication(id, 1, client, "Lab", category, "urn:test:api",
                "none", null, null, true, 90, 300, "self-contained", Set.of(CALLBACK), Set.of(scope)));
    }

    void android() throws IOException {
        accountsRead();
        operator.publishAndroid(new ClientPublisher.Publication(id, 1, client, "Lab", category, "urn:test:api",
                "none", null, null, false, 90, 300, "self-contained", Set.of(CALLBACK), Set.of("accounts.read")));
    }

    private void accountsRead() throws IOException {
        // The independent banking API recognizes this fixed scope. Reuse the same synthetic
        // permission across PDB reruns, with a unique role and test user per execution.
        var params = Map.of("scope", "accounts.read", "roleCode", role, "permission", "P_RENEWAL_LAB");
        for (String file : List.of("permission", "scope", "link-scope"))
            owner.update(sql("oracle/refresh/" + file), params);
        owner.update(sql("oracle/access/link-role"), params);
    }

    void renewable(String secret) throws IOException {
        accountsRead();
        owner.update(sql("oracle/grants/review-scope"), Map.of("scope", scope));
        var hash = "{bcrypt}" + new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12).encode(secret);
        operator.publishRefresh(new ClientPublisher.Publication(id, 1, client, "Lab", category, "urn:test:api",
                "client_secret_basic", hash, java.time.OffsetDateTime.now(java.time.ZoneOffset.UTC).plusDays(1),
                true, 90, 300, "self-contained", Set.of(CALLBACK), Set.of(scope, "accounts.read")),
                com.khesam.clients.security.RenewalPilot.LIMITS);
    }

    private void confidential(String secret, String audience) {
        var hash = "{bcrypt}" + new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12).encode(secret);
        operator.publish(new ClientPublisher.Publication(id, 0, client, "Lab", category, audience,
                "client_secret_basic", hash, java.time.OffsetDateTime.now(java.time.ZoneOffset.UTC).plusDays(1),
                false, 90, 300, "self-contained", Set.of(CALLBACK), Set.of(scope)));
    }

    void disable() { operator.withdraw(id, 1, ClientPublisher.Withdrawal.DISABLED); }

    void loseRole() throws IOException {
        assertThat(owner.update(sql("oracle/access/role-status"), Map.of("roleCode", role, "status", "DISABLED"))).isOne();
    }

    String request() {
        return "/oauth2/authorize?response_type=code&client_id=" + client + "&scope=" + scope
                + "&state=example-only&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback"
                + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    }

    static String destination(HttpResponse<String> response, String stage) {
        assertThat(response.statusCode()).as(stage).isEqualTo(303);
        var path = response.headers().firstValue("location").orElseThrow();
        assertThat(path).matches("/authorization/" + stage + "[?]flow=[a-f0-9-]{36}");
        return path;
    }

    HttpResponse<String> open(HttpsBrowserLab.Browser browser) throws Exception {
        var page = browser.send(destination(browser.send(request(), null), "login"), null);
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains(client, "data-authorization").doesNotContain("example-only", CALLBACK, "{{");
        return page;
    }
}
