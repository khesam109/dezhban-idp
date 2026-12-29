package com.khesam.server.security.admin;

import com.khesam.server.security.browser.BrowserThrottle;
import com.khesam.server.security.authorization.AuthorizationRequestPolicy;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.Collections;

public final class SupportAdmission extends OncePerRequestFilter {
    private final BrowserThrottle sources;
    private final URI issuer;

    private final String path;
    private final int bodyLimit;

    public SupportAdmission(Clock clock, String issuer, String path, int bodyLimit) {
        this.path = path;
        this.bodyLimit = bodyLimit;
        this.sources = new BrowserThrottle(clock);
        this.issuer = AuthorizationRequestPolicy.issuer(issuer);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        response.setHeader("Cache-Control", "no-store");
        if (sources.admit("support", request.getRemoteAddr(), 600) == null) {
            response.setStatus(429);
            return;
        }
        var headers = Collections.list(request.getHeaders("Authorization"));
        if (!AuthorizationRequestPolicy.matchesOrigin(issuer, request)
                || request.getDispatcherType() != DispatcherType.REQUEST
                || !path.equals(request.getRequestURI())
                || request.getQueryString() != null || request.getHeader("Cookie") != null
                || headers.size() > 1 || (!headers.isEmpty() && headers.getFirst().contains(","))
                || request.getContentLengthLong() < 0 || request.getContentLengthLong() > bodyLimit
                || request.getHeader("Transfer-Encoding") != null
                || !"application/x-www-form-urlencoded".equalsIgnoreCase(request.getContentType())) {
            response.setStatus(400);
            return;
        }
        try {
            chain.doFilter(request, response);
        } catch (AuthenticationServiceException unavailable) {
            // BearerTokenAuthenticationFilter rethrows provider outages. Never redirect to a browser login.
            logger.warn("Support token status unavailable");
            response.setStatus(503);
        }
    }
}
