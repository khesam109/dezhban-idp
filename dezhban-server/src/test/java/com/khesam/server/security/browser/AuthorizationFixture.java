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
    private static final String CALLBACK = "https://app.example.org/callback";
    private final UUID id = UUID.randomUUID();
    final String client = "app-" + id;
    private final String scope = "fixture." + id;
    private final String role = "R_" + id.toString().replace("-", "").toUpperCase(Locale.ROOT);
    private final ClientPublisher operator;
    private final NamedParameterJdbcTemplate owner;
    private final ClientCategory category;

    AuthorizationFixture(JdbcTemplate audit, long user, ClientCategory category) throws IOException {
        this.category = category;
        operator = new ClientPublisher(audit.getDataSource(), Clock.systemUTC());
        owner = new NamedParameterJdbcTemplate(audit);
        var params = Map.of("scope", scope, "roleCode", role, "permission", "P_" + role,
                "actor", "test-operator", "userId", user, "userType", category == ClientCategory.SOKAN ? "SOKAN_USER" : "MOBILE_USER");
        for (String file : List.of("permission", "scope", "link-scope", "role", "link-role")) {
            owner.update(sql("oracle/access/" + file), params);
        }
        assertThat(owner.update(sql("access/operations/grant-role"), params)).isOne();
        publish(0);
    }

    private static String sql(String path) throws IOException {
        return new ClassPathResource(path + ".sql").getContentAsString(StandardCharsets.UTF_8);
    }

    void publish(long version) {
        operator.publish(new ClientPublisher.Publication(id, version, client, "Lab", category, "urn:test:api",
                "none", null, null, false, 90, 300, "self-contained", Set.of(CALLBACK), Set.of(scope)));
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
