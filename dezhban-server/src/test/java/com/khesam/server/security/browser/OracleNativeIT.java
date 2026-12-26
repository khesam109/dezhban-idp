package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.ClientCategory;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.identity.api.*;

import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.ServerSocket;
import java.time.*;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;

class OracleNativeIT extends NativeLab {
    @Test void firstPhoneAndReturn() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        int port;
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        String target = "--spring.datasource.url=" + url;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class).run("--spring.profiles.active=migrate", target);
             var app = new SpringApplicationBuilder(DezhbanApplication.class, Android.class).properties(signing())
                     .run(target, "--server.address=127.0.0.1", "--server.port=" + port, "--server.ssl.enabled=true",
                             "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                             "--spring.profiles.active=authorization-code,native-oauth,token-lifecycle",
                        "--dezhban.lifecycle.client-revocation=true", "--dezhban.authorization.issuer=" + base)) {
            var accounts = app.getBean(Accounts.class);
            String name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            var client = new AuthorizationFixture(owner.getBean(JdbcTemplate.class), user.id(), ClientCategory.FIRST_PARTY_MOBILE);
            client.publish(1, true);
            var tokens = exercise(name, user.subject(), client.client, client.scope);
            raceRedemption(owner.getBean(JdbcTemplate.class), app.getBean(GrantStore.class),
                    app.getBean(TokenLifecycle.class), tokens, false);
            lifecycle(owner.getBean(JdbcTemplate.class), tokens, client.client, client.scope, user.subject());
        }
    }
}
