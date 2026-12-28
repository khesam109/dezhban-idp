package com.khesam.server.security.browser;

import com.khesam.authentication.api.*;
import com.khesam.identity.api.*;
import com.khesam.grants.api.ConsentStore;
import com.khesam.clients.api.ClientCategory;
import org.junit.jupiter.api.*;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;

import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static com.khesam.authentication.api.SessionResults.Reason.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class BrowserFlowTest {
    private final BrowserPolicy policy = new BrowserPolicy(100, Duration.ofMinutes(5), 5,
            Duration.ofMinutes(15), Duration.ofHours(8), 20, 10, 5);
    private final Instant now = Instant.parse("2026-01-10T09:00:00Z");
    private final Clock clock = mock(Clock.class);
    private final LoginFlowStore flows = new LoginFlowStore(clock, policy);
    private final MockHttpSession session = new MockHttpSession();
    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final Accounts accounts = mock(Accounts.class);
    private final Authenticators registry = mock(Authenticators.class);
    private final SessionEvidenceGuard guard = new SessionEvidenceGuard(accounts, registry, policy, clock);
    private final SessionResults results = mock(SessionResults.class);
    private final BrowserLoginCompletion completion = new BrowserLoginCompletion(guard, results, clock, policy,
            new HttpSessionCsrfTokenRepository());
    private final BrowserSecurityContextRepository contexts = new BrowserSecurityContextRepository();
    private final BrowserThrottle throttle = new BrowserThrottle(clock);
    private final UUID subject = UUID.randomUUID();

    @BeforeEach void setup() {
        when(clock.instant()).thenReturn(now);
        request.setSession(session);
        request.setRequestedSessionId(session.getId());
        request.setRequestedSessionIdValid(true);
        when(accounts.findById(1)).thenReturn(Optional.of(new AccountView(1, subject, AccountType.MOBILE_USER, true, null, 0)));
        when(registry.list(1)).thenReturn(List.of(new AuthenticatorView(2, 1, AccountType.MOBILE_USER,
                AuthenticatorMethod.PASSWORD, AuthenticatorStatus.ACTIVE, now, null, null, 0)));
    }

    @Test void hardwareChallengesShareOneSessionLimitAcrossTabsAndCannotUseMobileReferences() {
        var mobile = flows.start(session);
        var first = flows.start(session, true);
        var second = flows.start(session, true);
        assertThat(flows.claim(session, first, null)).isNull();
        assertThat(flows.claim(session, mobile, null, true)).isNull();
        for (int i = 0; i < 10; i++) {
            assertThat(flows.correlation(session, i % 2 == 0 ? first : second, true)).isNotNull();
        }
        assertThat(flows.correlation(session, first, true)).isNull();
        assertThat(flows.correlation(session, mobile)).isNotNull();
        when(clock.instant()).thenReturn(now.plusSeconds(60));
        assertThat(flows.correlation(session, second, true)).isNotNull();
    }

    @AfterEach void clear() { SecurityContextHolder.clearContext(); }

    @Test void tabReferencesAreBoundAndRetryKeepsCorrelationButExpiresAtOriginalDeadline() {
        String first = flows.start(session);
        String second = flows.start(session);
        assertThat(first).isNotEqualTo(second);
        assertThat(flows.claim(new MockHttpSession(), first, null)).isNull();
        var a = flows.claim(session, first, null);
        assertThat(flows.claim(session, second, null)).isNull();
        a.release();
        var retry = flows.claim(session, first, null);
        assertThat(retry.context.correlationId()).isEqualTo(a.context.correlationId());
        retry.release();
        var b = flows.claim(session, second, null);
        assertThat(b.context.correlationId()).isNotEqualTo(a.context.correlationId());
        when(clock.instant()).thenReturn(now.plus(policy.flowLifetime()));
        assertThat(b.current(request, clock.instant())).isFalse();
        b.release();
        assertThat(flows.claim(session, first, null)).isNull();
    }

    @Test void simultaneousClaimsHaveOneWinnerAndNoSessionMonitorIsHeldDuringVerification() throws Exception {
        var references = List.of(flows.start(session), flows.start(session));
        var barrier = new CyclicBarrier(2);
        var winners = new AtomicInteger();
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var tasks = references.stream().map(ref -> workers.submit(() -> {
                barrier.await(5, TimeUnit.SECONDS);
                if (flows.claim(session, ref, null) != null) winners.incrementAndGet();
                return true;
            })).toList();
            for (var task : tasks) task.get(10, TimeUnit.SECONDS);
        }
        assertThat(winners.get()).isOne();
    }

    @Test void authorizationContinuationIsBoundToOneAttemptAndOriginalDeadline() {
        var flow = new AuthorizationFlow(UUID.randomUUID(), "mobile-one", 1, ClientCategory.FIRST_PARTY_MOBILE,
                "https://mobile.example/callback", Set.of("read"), now, now.plusSeconds(5));
        String reference = flows.start(session, flow);
        String direct = flows.start(session);
        assertThat(flows.interaction(session, direct, true)).isNull();
        assertThat(flows.claim(session, reference, null, true)).isNull();
        var claim = flows.claim(session, reference, null);
        assertThat(claim.context.oauthClientId()).isEqualTo("mobile-one");
        assertThat(flows.interaction(session, reference, true)).isNull();
        UUID saved = UUID.randomUUID();
        claim.publish(saved);
        assertThat(flows.resume(session, saved, flow)).isNull();
        assertThat(flows.consume(session, reference, UUID.randomUUID())).isNull();
        assertThat(flows.consume(session, direct, saved)).isNull();
        when(clock.instant()).thenReturn(now.plusSeconds(5));
        assertThat(flows.consume(session, reference, saved)).isNull();
        assertThat(flows.resume(session, saved, flow)).isNull();
    }

    @Test void concurrentResultsCanOnlySpendOnePublishedContinuation() throws Exception {
        var flow = new AuthorizationFlow(UUID.randomUUID(), "panel", 2, ClientCategory.SOKAN,
                "https://panel.example/callback", Set.of("read"), now, now.plusSeconds(10));
        var reference = flows.start(session, flow);
        assertThat(flows.claim(session, reference, null)).isNull();
        var saved = UUID.randomUUID();
        flows.claim(session, reference, null, true).publish(saved);
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            Callable<Boolean> take = () -> {
                barrier.await(5, TimeUnit.SECONDS);
                return flows.consume(session, reference, saved) != null;
            };
            var a = pool.submit(take);
            var b = pool.submit(take);
            assertThat(List.of(a.get(10, TimeUnit.SECONDS), b.get(10, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(true, false);
        }
    }

    @Test void capsFormsAndNormalizesThrottleKeys() {
        for (int i = 0; i < 5; i++) assertThat(flows.start(session)).isNotNull();
        assertThat(flows.start(session)).isNull();
        assertThat(throttle.allowIdentifier(" Person ", 1)).isTrue();
        assertThat(throttle.allowIdentifier("PERSON", 1)).isFalse();
        when(clock.instant()).thenReturn(now.plusSeconds(300));
        assertThat(throttle.allowIdentifier("person", 1)).isTrue();
        assertThat(flows.start(session)).isNotNull();
    }

    private UsernamePasswordAuthenticationToken proof(LoginFlowStore.Claim claim) {
        var principal = new PasswordPrincipal(subject, 1, 2, now, UUID.randomUUID(), claim.context.correlationId());
        var auth = UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of(
                FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).issuedAt(now).build()));
        auth.setDetails(claim.context);
        return auth;
    }

    @Test void exactAbsoluteDeadlineAndAccountCutoffInvalidateEvidence() {
        var auth = proof(flows.claim(session, flows.start(session), null));
        when(clock.instant()).thenReturn(now.plus(policy.absolute()).minusNanos(1));
        assertThat(guard.accepts(auth)).isTrue();
        when(clock.instant()).thenReturn(now.plus(policy.absolute()));
        assertThat(guard.accepts(auth)).isFalse();
        when(clock.instant()).thenReturn(now);
        when(accounts.findById(1)).thenReturn(Optional.of(new AccountView(1, subject, AccountType.MOBILE_USER,
                true, now.plusNanos(1000), 1)));
        assertThat(guard.accepts(auth)).isFalse();
    }

    @Test void minimalContextIsInaccessibleUntilAuditAndOldIdStaysRejected() throws Exception {
        String ref = flows.start(session);
        var claim = flows.claim(session, ref, new byte[32]);
        BrowserLoginCompletion.begin(request, claim);
        var auth = proof(claim);
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(auth);
        completion.rotate(auth, request, response);
        contexts.saveContext(context, request, response);
        var stored = contexts.loadDeferredContext(request).get();
        assertThat(stored.getAuthentication().getDetails()).isNull();
        assertThat(stored.getAuthentication().getCredentials()).isNull();
        assertThat(stored).isNotSameAs(context);
        assertThat(session.getMaxInactiveInterval()).isEqualTo(900);
        var proof = (PasswordPrincipal) auth.getPrincipal();
        doAnswer(call -> {
            assertThat(claim.state.ready(proof.attemptId())).isFalse();
            assertThat(page(session.getId(), stored)).isEqualTo(409);
            return null;
        }).when(results).record(proof, CONTEXT_SAVED);
        completion.complete(request, response, auth);
        verify(results).record(proof, CONTEXT_SAVED);
        assertThat(claim.state.ready(proof.attemptId())).isTrue();
        assertThat(page(claim.originalId, stored)).isEqualTo(409);
        assertThat(page(session.getId(), stored)).isEqualTo(200);
        assertThat(flows.claim(session, ref, null)).isNull();
        when(registry.list(1)).thenReturn(List.of());
        assertThat(page(session.getId(), stored)).isEqualTo(303);
        assertThat(session.isInvalid()).isTrue();
    }

    private int page(String id, org.springframework.security.core.context.SecurityContext context) throws Exception {
        var lookup = new MockHttpServletRequest("GET", "/account");
        lookup.setSecure(true);
        lookup.setSession(session);
        lookup.setRequestedSessionId(id);
        SecurityContextHolder.setContext(context);
        var result = new MockHttpServletResponse();
        new BrowserEntryFilter(policy, throttle, guard).doFilter(lookup, result, new MockFilterChain());
        return result.getStatus();
    }

    @Test void sessionLostAfterAuditCannotProduceASecondResultOrARedirect() throws Exception {
        request.setParameter("flow", flows.start(session));
        for (var parameter : List.of("_csrf", "username", "password")) request.setParameter(parameter, "value");
        doAnswer(call -> {
            session.invalidate();
            return null;
        }).when(results).record(any(), eq(CONTEXT_SAVED));
        var filter = new LoginAdmissionFilter(flows, completion, throttle, policy);
        filter.doFilter(request, response, (req, res) -> {
            var auth = proof(BrowserLoginCompletion.current(request).claim);
            completion.rotate(auth, request, response);
            var context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(auth);
            contexts.saveContext(context, request, response);
            completion.complete(request, response, auth);
        });
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getHeader("Location")).isNull();
        verify(results, only()).record(any(), eq(CONTEXT_SAVED));
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test void expiryDuringHashCannotResurrectTheSession() throws Exception {
        failure(FLOW_INVALIDATED);
    }

    @Test void strategyThatFailsToRotateIsAuditedAndInvalidated() throws Exception {
        failure(SESSION_STRATEGY_FAILED);
    }

    @Test void failedSaveDiscardsPartialSession() throws Exception {
        failure(CONTEXT_SAVE_FAILED);
    }

    @Test void concurrentRevocationAfterProofPreventsSignIn() throws Exception {
        failure(EVIDENCE_REJECTED);
    }

    private void failure(SessionResults.Reason reason) throws Exception {
        request.setParameter("flow", flows.start(session));
        for (var parameter : List.of("_csrf", "username", "password")) request.setParameter(parameter, "value");
        var filter = new LoginAdmissionFilter(flows, completion, throttle, policy);
        filter.doFilter(request, response, (req, res) -> {
            var login = BrowserLoginCompletion.current(request);
            var auth = proof(login.claim);
            if (reason == FLOW_INVALIDATED) session.invalidate();
            if (reason == SESSION_STRATEGY_FAILED) request.setRequestedSessionIdValid(false);
            completion.rotate(auth, request, response);
            if (reason == CONTEXT_SAVE_FAILED) session.invalidate();
            var context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(auth);
            contexts.saveContext(context, request, response);
            when(registry.list(1)).thenReturn(List.of());
            completion.complete(request, response, auth);
        });
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(session.isInvalid()).isTrue();
        verify(results, only()).record(any(), eq(reason));
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test void promptCannotFollowAnotherAccountTabOrExpiredSession() {
        var proof = new PasswordPrincipal(subject, 1, 2, now, UUID.randomUUID(), UUID.randomUUID());
        var flow = new AuthorizationFlow(UUID.randomUUID(), "client", 1, ClientCategory.FIRST_PARTY_MOBILE,
                "https://app.example/callback", Set.of("read"), now, now.plusSeconds(5));
        flows.claim(session, flows.start(session), null).publish(proof.attemptId());
        var terms = new ConsentStore.Terms(1, "App", "api", "v1", Map.of("read", new ConsentStore.Scope(1, "Read")));
        var pending = new ConsentStore.Request(new ConsentStore.Pair(subject, flow.registration()),
                proof.attemptId(), 1, terms, flow.expires());
        flows.present(session, new LoginFlowStore.Prompt("first", flow, pending, false));
        flows.present(session, new LoginFlowStore.Prompt("second", flow, pending, false));
        var other = new PasswordPrincipal(UUID.randomUUID(), 1, 2, now, proof.attemptId(), proof.correlationId());
        assertThatThrownBy(() -> flows.takePrompt(session, proof, "first")).isInstanceOf(ConsentStore.Stale.class);
        assertThatThrownBy(() -> flows.takePrompt(session, other, "second")).isInstanceOf(ConsentStore.Stale.class);
        assertThatThrownBy(() -> flows.takePrompt(null, proof, "second")).isInstanceOf(ConsentStore.Stale.class);
        when(clock.instant()).thenReturn(flow.expires());
        assertThatThrownBy(() -> flows.takePrompt(session, proof, "second")).isInstanceOf(ConsentStore.Stale.class);
    }
}
