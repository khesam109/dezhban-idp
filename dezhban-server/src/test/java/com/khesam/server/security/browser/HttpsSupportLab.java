package com.khesam.server.security.browser;

import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.identity.api.*;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.URI;
import java.net.http.*;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static org.assertj.core.api.Assertions.*;

abstract class HttpsSupportLab extends HttpsHardwareLab {
    final String secret = UUID.randomUUID().toString();
    JdbcTemplate owner;
    Accounts accounts;
    HardwareProvisioner provisioner;
    HttpClient http;
    String reader, writer;

    String name() { return "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000); }

    long operator(UUID subject, KeyPair pair, X509Certificate cert) throws Exception {
        long user = owner.queryForObject(sql("identity/next-user-id"), Long.class);
        owner.update(sql("identity/insert-account"), user, subject.toString(), "sokan" + user, "SOKAN_USER");
        owner.update(sql("identity/insert-profile"), user, "SOKAN_USER", name());
        owner.update(sql("identity/insert-primary-mobile"), user);
        accounts.activate(user, accounts.findById(user).orElseThrow().version());
        enroll(provisioner, subject, pair, cert);
        return user;
    }

    String authorize(Browser browser, AuthorizationFixture panel, KeyPair key, X509Certificate cert)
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

    HttpResponse<String> send(String operation, String bearer, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + (operation.equals("clients") ? "/admin/clients" : "/admin/accounts/" + operation)))
                .header("Content-Type", "application/x-www-form-urlencoded").timeout(Duration.ofSeconds(20));
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        var response = http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("set-cookie")).isEmpty();
        assertThat(response.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
        if (response.statusCode() != 200) assertThat(response.body()).isEmpty();
        return response;
    }

    String command(AccountView target, boolean suspend) {
        return "subject=" + target.subject() + "&command=" + UUID.randomUUID() + "&version=" + target.version()
                + (suspend ? "&action=SUSPEND&reason=SECURITY_REVIEW" : "&action=RESTORE&reason=REVIEW_CLEARED");
    }

    String change(String input, int status) throws Exception {
        var result = send("change", writer, input);
        assertThat(result.statusCode()).isEqualTo(status);
        return result.headers().firstValue("X-Request-Id").orElse(null);
    }

    AccountView mobile(String name) {
        var at = Instant.parse("2025-01-01T00:00:00Z");
        return accounts.provisionMobile(new VerifiedMobileIdentity(name,
                new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", at, at));
    }
}
