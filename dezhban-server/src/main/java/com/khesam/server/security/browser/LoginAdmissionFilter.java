package com.khesam.server.security.browser;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.function.Predicate;

/** Runs after CSRF and wraps strategy, context save and success handling. */
public final class LoginAdmissionFilter extends OncePerRequestFilter {
    private static final System.Logger LOG = System.getLogger(LoginAdmissionFilter.class.getName());
    private final LoginFlowStore flows;
    private final BrowserLoginCompletion completion;
    private final BrowserThrottle throttle;
    private final BrowserPolicy policy;
    private final Predicate<AuthorizationFlow> currentClient;

    public LoginAdmissionFilter(LoginFlowStore flows, BrowserLoginCompletion completion,
                                BrowserThrottle throttle, BrowserPolicy policy) {
        this(flows, completion, throttle, policy, null);
    }

    public LoginAdmissionFilter(LoginFlowStore flows, BrowserLoginCompletion completion,
                                BrowserThrottle throttle, BrowserPolicy policy, Predicate<AuthorizationFlow> currentClient) {
        this.currentClient = currentClient;
        this.flows = flows;
        this.completion = completion;
        this.throttle = throttle;
        this.policy = policy;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean sokan = request.getRequestURI().equals(request.getContextPath() + "/sokan/login");
        boolean device = request.getRequestURI().equals(request.getContextPath() + "/webauthn/login");
        if (!"POST".equals(request.getMethod()) || (!sokan && !device &&
                !request.getRequestURI().equals(request.getContextPath() + "/login"))) {
            chain.doFilter(request, response);
            return;
        }
        for (String key : sokan ? List.of("flow", "_csrf", "id", "format", "certificateSha256", "signature")
                : device ? List.of("flow", "_csrf", "id", "rawId", "clientData",
                "authData", "signature", "userHandle", "attachment") : List.of("flow", "username", "password", "_csrf")) {
            var values = request.getParameterValues(key);
            if (values == null || values.length != 1) {
                response.setStatus(400);
                return;
            }
        }
        var source = (byte[]) request.getAttribute(BrowserEntryFilter.SOURCE);
        var claim = flows.claim(request.getSession(false), request.getParameter("flow"), source, sokan);
        if (claim == null) {
            response.setStatus(409);
            return;
        }
        var login = BrowserLoginCompletion.begin(request, claim);
        try {
            // A disabled or changed registration must never turn into an unattributed direct login.
            if (claim.authorization != null && (currentClient == null || !currentClient.test(claim.authorization)
                    || (device && claim.authorization.enrolling()))) {
                response.setStatus(409);
                return;
            }
            if (!sokan && !device && !throttle.allowIdentifier(request.getParameter("username"), policy.identifierPerMinute())) {
                response.setStatus(429);
                return;
            }
            chain.doFilter(request, response);
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.ERROR, "Browser sign-in unavailable ({0})", unavailable.getClass().getSimpleName());
            // Filter failures outside AuthenticationException must never leak JDBC diagnostics.
            if (!response.isCommitted()) response.setStatus(503);
        } finally {
            try {
                if (login.proof != null && !login.published) {
                    if (!response.isCommitted()) response.setStatus(503);
                    completion.abort(login);
                }
            } catch (RuntimeException auditUnavailable) {
                // SessionResultService already emitted the restricted emergency marker.
                if (!response.isCommitted()) response.setStatus(503);
            } finally {
                claim.release();
            }
        }
    }
}
