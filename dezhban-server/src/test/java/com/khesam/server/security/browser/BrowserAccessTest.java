package com.khesam.server.security.browser;

import com.khesam.access.api.AccessPolicy;
import com.khesam.access.api.EffectiveAccess;
import com.khesam.authentication.api.*;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class BrowserAccessTest {
    private final Instant now = Instant.parse("2026-02-01T10:00:00Z");
    private final UUID subject = UUID.randomUUID();
    private final Accounts accounts = mock(Accounts.class);
    private final Authenticators authenticators = mock(Authenticators.class);
    private final AccessPolicy policy = mock(AccessPolicy.class);
    private final BrowserPolicy limits = new BrowserPolicy(100, Duration.ofMinutes(5), 5,
            Duration.ofMinutes(15), Duration.ofHours(8), 20, 10, 5);
    private final BrowserAccess browser = new BrowserAccess(new SessionEvidenceGuard(accounts, authenticators,
            limits, Clock.fixed(now, ZoneOffset.UTC)), policy);
    private final PasswordPrincipal proof = new PasswordPrincipal(subject, 7, 9, now, UUID.randomUUID(), UUID.randomUUID());
    private final UsernamePasswordAuthenticationToken auth = UsernamePasswordAuthenticationToken.authenticated(
            proof, null, List.of(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    .issuedAt(now).build()));
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/example");
    private final RequestAuthorizationContext context = new RequestAuthorizationContext(request);

    @BeforeEach void liveAccount() {
        when(accounts.findById(7)).thenReturn(Optional.of(new AccountView(7, subject, AccountType.MOBILE_USER, true, null, 0)));
        when(authenticators.list(7)).thenReturn(List.of(new AuthenticatorView(9, 7, AccountType.MOBILE_USER,
                AuthenticatorMethod.PASSWORD, AuthenticatorStatus.ACTIVE, now, null, null, 0)));
    }

    @Test void traceTheRealFilterWithoutPublishingABusinessEndpoint() throws Exception {
        var routes = RequestMatcherDelegatingAuthorizationManager.builder()
                .add(req -> "/example".equals(req.getRequestURI()), browser.requires("PAYMENT_READ")).build();
        var filter = new AuthorizationFilter(routes);
        var chain = new MockFilterChain();
        when(policy.evaluate(7, subject, now)).thenReturn(EffectiveAccess.NONE,
                new EffectiveAccess(Set.of("PAYMENT_READ"), Set.of()));
        try {
            SecurityContextHolder.getContext().setAuthentication(auth);
            // Without ExceptionTranslationFilter the denial reaches the test as an exception.
            assertThatThrownBy(() -> filter.doFilter(request, new MockHttpServletResponse(), chain))
                    .isInstanceOf(AuthorizationDeniedException.class);
            assertThat(chain.getRequest()).isNull();
            filter.doFilter(new MockHttpServletRequest("GET", "/example"), new MockHttpServletResponse(), chain);
            assertThat(chain.getRequest()).isNotNull();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test void permissionChangeTakesEffectWithTheSameAuthenticatedPrincipal() {
        request.setParameter("userId", "88");
        var read = browser.requires("PAYMENT_READ");
        when(policy.evaluate(7, subject, now)).thenReturn(
                new EffectiveAccess(Set.of("PAYMENT_READ"), Set.of("payments.read")), EffectiveAccess.NONE);
        assertThat(read.authorize(() -> auth, context).isGranted()).isTrue();
        assertThat(read.authorize(() -> auth, context).isGranted()).isFalse();
        verify(policy, times(2)).evaluate(7, subject, now);
        assertThat(auth.getAuthorities()).hasSize(1);
    }

    @Test void neitherScopeNorFactorGrantsTheInternalPermission() {
        when(policy.evaluate(7, subject, now)).thenReturn(new EffectiveAccess(Set.of(), Set.of("PAYMENT_READ")));
        assertThat(browser.requires("PAYMENT_READ").authorize(() -> auth, context).isGranted()).isFalse();
        assertThat(browser.requires(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                .authorize(() -> auth, context).isGranted()).isFalse();
    }

    @Test void invalidEvidenceIsDeniedBeforeReadingPolicy() {
        var forged = UsernamePasswordAuthenticationToken.authenticated(proof, null,
                List.of(new SimpleGrantedAuthority("PAYMENT_READ")));
        var read = browser.requires("PAYMENT_READ");
        assertThat(read.authorize(() -> forged, context).isGranted()).isFalse();
        assertThat(browser.current(null)).isEqualTo(EffectiveAccess.NONE);
        assertThat(browser.current(UsernamePasswordAuthenticationToken.unauthenticated(proof, null)))
                .isEqualTo(EffectiveAccess.NONE);
        when(authenticators.list(7)).thenReturn(List.of());
        assertThat(read.authorize(() -> auth, context).isGranted()).isFalse();
        verifyNoInteractions(policy);
    }

    @Test void unavailablePolicyAbortsAuthorizationWithoutUsingAnOldDecision() {
        var read = browser.requires("PAYMENT_READ");
        when(policy.evaluate(7, subject, now)).thenReturn(new EffectiveAccess(Set.of("PAYMENT_READ"), Set.of()))
                .thenThrow(new DataAccessResourceFailureException("fixture"));
        assertThat(read.authorize(() -> auth, context).isGranted()).isTrue();
        assertThatThrownBy(() -> read.authorize(() -> auth, context))
                .isInstanceOf(DataAccessResourceFailureException.class);
    }

    @Test void decisionCannotBeChangedByMutatingTheInputOrResult() {
        var source = new HashSet<>(Set.of("PAYMENT_READ"));
        var result = new EffectiveAccess(source, Set.of());
        source.clear();
        assertThat(result.permissions()).containsExactly("PAYMENT_READ");
        assertThatThrownBy(() -> result.permissions().clear()).isInstanceOf(UnsupportedOperationException.class);
    }
}
