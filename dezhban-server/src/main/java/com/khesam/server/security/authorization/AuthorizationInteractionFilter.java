package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.AuthorizationFlow;
import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.authentication.api.HardwarePrincipal;
import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

/** Terminal lab boundary. Never continue to the SAS provider that would create a code. */
public final class AuthorizationInteractionFilter extends OncePerRequestFilter {
    private final LoginFlowStore flows;

    public AuthorizationInteractionFilter(LoginFlowStore flows) { this.flows = flows; }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) {
        // This is the 7.2 pre-validation filter's request attribute. It vanishes on redirect.
        var value = request.getAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName());
        if (request.getDispatcherType() != DispatcherType.REQUEST
                || !(value instanceof OAuth2AuthorizationCodeRequestAuthenticationToken token) || !token.isValidated()
                || !(token.getDetails() instanceof AuthorizationFlow flow)) {
            response.setStatus(400);
            return;
        }
        var session = request.getSession(false);
        if (session != null && !session.getId().equals(request.getRequestedSessionId())) {
            response.setStatus(409);
            return;
        }
        var auth = SecurityContextHolder.getContext().getAuthentication();
        String reference;
        String destination;
        if (auth == null || auth instanceof AnonymousAuthenticationToken) {
            reference = flows.start(request.getSession(true), flow);
            destination = "/authorization/login";
        } else if (flow.enrolling()) {
            // Require explicit CSRF-protected logout. A GET must never invalidate another tab's session.
            response.setStatus(303);
            response.setHeader("Location", "/authorization/restart");
            return;
        } else if (auth.isAuthenticated() && auth.getPrincipal() instanceof BrowserPrincipal proof
                && flow.sokan() == (proof instanceof HardwarePrincipal)) {
            // The one-use destination rechecks the published attempt and live evidence.
            reference = flows.resume(session, proof.attemptId(), flow);
            destination = "/authorization/result";
        } else {
            response.setStatus(403);
            return;
        }
        if (reference == null) {
            response.setStatus(409);
            return;
        }
        response.setStatus(303);
        response.setHeader("Location", destination + "?flow=" + reference);
    }
}
