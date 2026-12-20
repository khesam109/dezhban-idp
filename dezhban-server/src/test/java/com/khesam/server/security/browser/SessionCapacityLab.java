package com.khesam.server.security.browser;

import com.khesam.authentication.api.PasswordPrincipal;
import org.apache.catalina.Context;
import org.apache.catalina.Manager;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;

/** Opt-in, isolated heap experiment. Synthetic sessions only. Never invoke GC on a serving JVM. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "spring.profiles.active=test", "spring.datasource.url=jdbc:h2:mem:capacity",
        "spring.datasource.password=", "spring.jpa.hibernate.ddl-auto=none", "spring.datasource.hikari.connection-init-sql=",
        "dezhban.browser.max-sessions=100000"
})
class SessionCapacityLab {
    private final HttpSessionCsrfTokenRepository csrf = new HttpSessionCsrfTokenRepository();

    @Test void measure(@Autowired ServletWebServerApplicationContext app, @Autowired LoginFlowStore flows)
            throws InterruptedException {
        var tomcat = ((TomcatWebServer) app.getWebServer()).getTomcat();
        var manager = ((Context) tomcat.getHost().findChild("")).getManager();
        try {
            for (int i = 0; i < 1000; i++) populate(manager, flows, i);
            expire(manager);
            long base = usedHeap();
            int count = 0;
            for (int target : new int[]{5000, 25000, 75000, 100000}) {
                while (count < target) populate(manager, flows, ++count);
                long delta = usedHeap() - base;
                assertThat(manager.getActiveSessions()).isEqualTo(target);
                System.out.printf("heap sample sessions=%d deltaBytes=%d bytesPerSession=%d%n", target, delta, delta / target);
            }
            assertThatThrownBy(() -> manager.createSession(null)).isInstanceOf(TooManyActiveSessionsException.class);
        } finally {
            expire(manager);
        }
    }

    private void populate(Manager manager, LoginFlowStore flows, int id) {
        var session = manager.createSession(null).getSession();
        var request = new MockHttpServletRequest();
        request.setSession(session);
        csrf.saveToken(csrf.generateToken(request), request, new MockHttpServletResponse());
        String form = flows.start(session);
        if (id % 5 == 0) return; // One anonymous form in every five sessions.
        var claim = flows.claim(session, form, null);
        var now = Instant.now();
        var proof = new PasswordPrincipal(UUID.randomUUID(), id, id, now, UUID.randomUUID(), claim.context.correlationId());
        var factor = FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).issuedAt(now).build();
        var context = new SecurityContextImpl(UsernamePasswordAuthenticationToken.authenticated(proof, null, List.of(factor)));
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
        session.setMaxInactiveInterval(900);
        claim.publish(proof.attemptId());
    }

    private void expire(Manager manager) {
        for (var session : manager.findSessions()) session.expire();
    }

    private long usedHeap() throws InterruptedException {
        System.gc();
        Thread.sleep(300);
        var runtime = Runtime.getRuntime();
        return runtime.totalMemory() - runtime.freeMemory();
    }
}
