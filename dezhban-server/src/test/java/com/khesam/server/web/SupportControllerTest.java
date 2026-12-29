package com.khesam.server.web;

import com.khesam.access.api.MobileAccountReads;
import com.khesam.access.api.MobileAccountReads.*;
import com.khesam.server.application.AccountLookup;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.transaction.TransactionSystemException;

import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;

class SupportControllerTest {
    private final UUID target = UUID.randomUUID();
    private final Operator actor = new Operator(1, UUID.randomUUID(), Instant.EPOCH, UUID.randomUUID(),
            "sokan", 1, UUID.randomUUID(), UUID.randomUUID(), true);
    private final DefaultOAuth2AuthenticatedPrincipal principal = new DefaultOAuth2AuthenticatedPrincipal(
            actor.subject().toString(), Map.of("operator", actor), List.of());

    @Test void neverReleaseAnAccountIfItsAuditFails() {
        var controller = controller(new MobileAccountReads() {
            public Decision lookup(Operator operator, UUID id) {
                return new Decision(Outcome.ALLOWED, new Account(id, true, List.of()), 1L);
            }

            public void record(UUID id, Operator operator, UUID subject, Outcome outcome) {
                assertThat(outcome).isEqualTo(Outcome.ALLOWED);
                throw new TransactionSystemException("Write failed");
            }
        });
        var result = controller.lookup(request(), principal);
        assertThat(result.getStatusCode().value()).isEqualTo(503);
        assertThat(result.getBody()).isNull();
        assertThat(result.getHeaders().containsHeader("X-Request-Id")).isFalse();
    }

    @Test void denyAndAuditEachRequestUntilActorLimit() {
        var events = new HashSet<UUID>();
        var controller = controller(new MobileAccountReads() {
            public Decision lookup(Operator operator, UUID id) {
                return new Decision(Outcome.DENIED, null, null);
            }

            public void record(UUID id, Operator operator, UUID subject, Outcome outcome) {
                assertThat(operator).isEqualTo(actor);
                assertThat(subject).isEqualTo(target);
                assertThat(outcome).isEqualTo(Outcome.DENIED);
                assertThat(events.add(id)).isTrue();
            }
        });
        for (int i = 0; i < 60; i++) {
            var result = controller.lookup(request(), principal);
            assertThat(result.getStatusCode().value()).isEqualTo(403);
            assertThat(result.getBody()).isNull();
            assertThat(events).contains(UUID.fromString(result.getHeaders().getFirst("X-Request-Id")));
        }
        assertThat(controller.lookup(request(), principal).getStatusCode().value()).isEqualTo(429);
        assertThat(events).hasSize(60);
    }

    private MockHttpServletRequest request() {
        var request = new MockHttpServletRequest();
        request.addParameter("subject", target.toString());
        return request;
    }

    private SupportController controller(MobileAccountReads reads) {
        return new SupportController(new AccountLookup(reads), Clock.fixed(Instant.EPOCH, ZoneOffset.UTC));
    }
}
