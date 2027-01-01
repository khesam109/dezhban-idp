package com.khesam.server.operations;

import com.khesam.server.security.browser.BrowserLoginCompletion;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import static com.khesam.server.operations.SecurityMetrics.Operation.*;

/** Wrap the whole security chain once, including admission failures and throttling. */
public final class SecurityRequestMetricsFilter extends OncePerRequestFilter {
    private static final Map<String, SecurityMetrics.Operation> ROUTES = Map.of(
            "/oauth2/authorize", AUTHORIZE, "/oauth2/token", TOKEN, "/oauth2/introspect", INTROSPECT,
            "/oauth2/revoke", REVOKE, "/login", LOGIN, "/sokan/login", LOGIN, "/webauthn/login", LOGIN);
    private final SecurityMetrics metrics;

    public SecurityRequestMetricsFilter(SecurityMetrics metrics) { this.metrics = metrics; }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var operation = ROUTES.get(request.getRequestURI());
        if (operation == null || operation == LOGIN && !"POST".equals(request.getMethod())) {
            chain.doFilter(request, response);
            return;
        }
        long start = System.nanoTime();
        boolean completed = false;
        try {
            chain.doFilter(request, response);
            completed = true;
        } finally {
            metrics.request(operation, completed ? response.getStatus() : 503,
                    operation == LOGIN && BrowserLoginCompletion.published(request), System.nanoTime() - start);
        }
    }
}
