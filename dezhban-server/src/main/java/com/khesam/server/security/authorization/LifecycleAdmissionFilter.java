package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.BrowserThrottle;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.*;

/** Split the stateless, Basic-only protocol endpoints from both login and token issuance. */
public final class LifecycleAdmissionFilter extends OncePerRequestFilter {
    private final URI issuer;
    private final String path;
    private final BrowserThrottle throttle;
    private final int sourceLimit;
    private final int callerLimit;

    public LifecycleAdmissionFilter(URI issuer, String path, Clock clock, int sourceLimit, int callerLimit) {
        this.issuer = issuer;
        this.path = path;
        this.throttle = new BrowserThrottle(clock);
        if (sourceLimit < 1 || callerLimit < 1) throw new IllegalArgumentException("Invalid endpoint limits");
        this.sourceLimit = sourceLimit;
        this.callerLimit = callerLimit;
    }

    public void admitCaller(String id) {
        if (throttle.admit("caller", id, callerLimit) == null)
            throw new OAuth2AuthenticationException("rate_limited");
    }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        response.setHeader("Referrer-Policy", "no-referrer");
        if (!AuthorizationRequestPolicy.matchesOrigin(issuer, request) || request.getDispatcherType() != DispatcherType.REQUEST
                || !path.equals(request.getRequestURI()) || !"POST".equals(request.getMethod())) {
            response.setStatus(403);
            return;
        }
        if (throttle.admit("source", request.getRemoteAddr(), sourceLimit) == null) {
            error(response, 429, "rate_limited");
            return;
        }
        var headers = Collections.list(request.getHeaders("Authorization"));
        if (headers.size() != 1 || !headers.getFirst().matches("(?i)Basic [A-Za-z0-9+/]{1,512}={0,2}")) {
            unauthorized(response);
            return;
        }
        try {
            if (!supported(request)) {
                error(response, 400, "invalid_request");
                return;
            }
        } catch (IllegalArgumentException | IllegalStateException malformed) {
            error(response, 400, "invalid_request");
            return;
        }
        try {
            chain.doFilter(request, response);
        } catch (RuntimeException unavailable) {
            // Diagnostics must not include request parameters, credentials or JDBC exception messages.
            logger.error("Token lifecycle unavailable (" + unavailable.getClass().getSimpleName() + ")");
            if (!response.isCommitted()) error(response, 503, "temporarily_unavailable");
        }
    }

    private boolean supported(HttpServletRequest request) {
        if (request.getQueryString() != null || request.getHeader("Cookie") != null
                || request.getHeader("Transfer-Encoding") != null || request.getContentType() == null
                || !"application/x-www-form-urlencoded".equalsIgnoreCase(request.getContentType().split(";",2)[0].trim())
                || request.getContentLengthLong() < 1 || request.getContentLengthLong() > 16384) return false;
        var form = request.getParameterMap();
        if (!form.containsKey("token") || !Set.of("token", "token_type_hint").containsAll(form.keySet())) return false;
        for (var values : form.values()) {
            if (values.length != 1 || values[0].isBlank() || values[0].length() > 12288
                    || !values[0].chars().allMatch(c -> c >= 33 && c <= 126)) return false;
        }
        // A hint cannot switch the submitted credential into a different verification path.
        return !form.containsKey("token_type_hint") || form.get("token_type_hint")[0].length() <= 64;
    }

    public static void failure(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex)
            throws IOException {
        String code = ex instanceof OAuth2AuthenticationException oauth ? oauth.getError().getErrorCode() : "invalid_client";
        if ("rate_limited".equals(code)) error(res, 429, code);
        else if ("invalid_request".equals(code)) error(res, 400, code);
        else unauthorized(res);
    }

    private static void unauthorized(HttpServletResponse res) throws IOException {
        res.setHeader("WWW-Authenticate", "Basic realm=\"dezhban\"");
        error(res, 401, "invalid_client");
    }

    private static void error(HttpServletResponse response, int status, String code) throws IOException {
        response.resetBuffer();
        response.setStatus(status);
        if (status == 429) response.setHeader("Retry-After", "60");
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }
}
