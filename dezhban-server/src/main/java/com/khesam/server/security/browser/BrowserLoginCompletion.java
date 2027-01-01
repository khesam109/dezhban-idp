package com.khesam.server.security.browser;

import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.authentication.api.HardwarePrincipal;
import com.khesam.authentication.api.SessionResults;
import com.khesam.authentication.api.LoginContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfTokenRepository;

import java.time.Clock;

import static com.khesam.authentication.api.SessionResults.Reason.*;

/** One request owns the transition from claimed form to audited session. */
public final class BrowserLoginCompletion {
    private static final String KEY = BrowserLoginCompletion.class.getName();
    private final SessionEvidenceGuard guard;
    private final SessionResults results;
    private final Clock clock;
    private final BrowserPolicy policy;
    private final ChangeSessionIdAuthenticationStrategy rotation = new ChangeSessionIdAuthenticationStrategy();
    private final CsrfAuthenticationStrategy renewCsrf;

    public BrowserLoginCompletion(SessionEvidenceGuard guard, SessionResults results, Clock clock,
                                  BrowserPolicy policy, CsrfTokenRepository csrf) {
        this.guard = guard;
        this.results = results;
        this.clock = clock;
        this.policy = policy;
        this.renewCsrf = new CsrfAuthenticationStrategy(csrf);
    }

    static final class Login {
        final LoginFlowStore.Claim claim;
        BrowserPrincipal proof;
        SessionResults.Reason failure = FLOW_INVALIDATED;
        boolean saved;
        boolean auditStarted;
        boolean published;

        Login(LoginFlowStore.Claim claim) { this.claim = claim; }
    }

    static Login begin(HttpServletRequest request, LoginFlowStore.Claim claim) {
        var login = new Login(claim);
        request.setAttribute(KEY, login);
        return login;
    }

    /** A redirect alone is insufficient evidence of an audited session. */
    public static boolean published(HttpServletRequest request) {
        return request.getAttribute(KEY) instanceof Login login && login.published;
    }

    static Login current(HttpServletRequest request) {
        return (Login) request.getAttribute(KEY);
    }

    public LoginContext details(HttpServletRequest request) { return current(request).claim.context; }

    public boolean enrolling(HttpServletRequest request) {
        var flow = current(request).claim.authorization;
        return flow != null && flow.enrolling();
    }

    public String reference(HttpServletRequest request) { return current(request).claim.reference; }

    public void rotate(Authentication auth, HttpServletRequest request, HttpServletResponse response) {
        var login = current(request);
        login.proof = (BrowserPrincipal) auth.getPrincipal();
        var claim = login.claim;
        if (!claim.current(request, clock.instant()) || !claim.originalId.equals(claim.session.getId())
                || !claim.context.correlationId().equals(login.proof.correlationId())) {
            throw new IllegalStateException("Lost login binding");
        }
        login.failure = SESSION_STRATEGY_FAILED;
        rotation.onAuthentication(auth, request, response);
        if (claim.originalId.equals(claim.session.getId())) throw new IllegalStateException("ID did not rotate");
        renewCsrf.onAuthentication(auth, request, response);
        claim.session.setMaxInactiveInterval(Math.toIntExact(policy.idle().toSeconds()));
        login.failure = CONTEXT_SAVE_FAILED;
    }

    public void complete(HttpServletRequest request, HttpServletResponse response, Authentication auth) {
        var login = current(request);
        if (!login.saved) throw new IllegalStateException("Missing context");
        login.failure = EVIDENCE_REJECTED;
        if (!guard.accepts(auth)) throw new IllegalStateException("Stale login proof");
        login.failure = FLOW_INVALIDATED;
        if (!login.claim.current(request, clock.instant())) throw new IllegalStateException("Expired flow");

        // A timeout after INSERT is ambiguous. Never append a second, conflicting result.
        login.auditStarted = true;
        results.record(login.proof, CONTEXT_SAVED);
        login.claim.publish(login.proof.attemptId());
        login.published = true;
        response.setStatus(HttpServletResponse.SC_SEE_OTHER);
        String destination = login.proof instanceof HardwarePrincipal ? "/sokan/account" : "/account";
        if (login.claim.authorization != null) destination = "/authorization/result?flow=" + login.claim.reference;
        response.setHeader("Location", request.getContextPath() + destination);
    }

    void abort(Login login) {
        SecurityContextHolder.clearContext();
        try {
            login.claim.session.invalidate();
        } catch (IllegalStateException alreadyGone) {
            // Logout or expiry already invalidated the browser state.
        }
        if (login.proof != null && !login.auditStarted) {
            login.auditStarted = true;
            results.record(login.proof, login.failure);
        }
    }
}
