package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.BrowserPolicy;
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

/** Narrow the SAS token endpoint before parsing credentials or making database calls. */
public final class TokenAdmissionFilter extends OncePerRequestFilter {
    private static final Set<String> PUBLIC = Set.of("grant_type", "client_id", "code", "redirect_uri", "code_verifier");
    private static final Set<String> BASIC = Set.of("grant_type", "code", "redirect_uri", "code_verifier");
    private final URI issuer;
    private final BrowserThrottle throttle;
    private final int limit;
    private final boolean nativeEnabled;
    private final boolean refreshEnabled;
    private final AndroidExchange android;

    public TokenAdmissionFilter(URI issuer, Clock clock, BrowserPolicy policy) {
        this(issuer, clock, policy, false);
    }

    public TokenAdmissionFilter(URI issuer, Clock clock, BrowserPolicy policy, boolean nativeEnabled) {
        this(issuer, clock, policy, nativeEnabled, false);
    }

    public TokenAdmissionFilter(URI issuer, Clock clock, BrowserPolicy policy, boolean nativeEnabled, boolean refreshEnabled) {
        this(issuer, clock, policy, nativeEnabled, refreshEnabled, null);
    }

    public TokenAdmissionFilter(URI issuer, Clock clock, BrowserPolicy policy, boolean nativeEnabled,
                                boolean refreshEnabled, AndroidExchange android) {
        this.android = android;
        this.refreshEnabled = refreshEnabled;
        this.nativeEnabled = nativeEnabled;
        this.issuer = issuer;
        throttle = new BrowserThrottle(clock);
        limit = policy.submissionsPerMinute();
    }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        response.setHeader("Referrer-Policy", "no-referrer");
        if (!AuthorizationRequestPolicy.matchesOrigin(issuer, request)
                || request.getDispatcherType() != DispatcherType.REQUEST || !request.getRequestURI().equals("/oauth2/token")) {
            response.setStatus(403);
            return;
        }
        byte[] source = throttle.admit("token", request.getRemoteAddr(), limit);
        request.setAttribute(NativeForm.SOURCE, source);
        if (source == null) {
            response.setHeader("Retry-After", "60");
            response.setStatus(429);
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
            if (android != null && android.named(request)) {
                com.khesam.dpop.ProofVerifier.Proof proof;
                try {
                    proof = android.verify(request, issuer + "/oauth2/token", false);
                } catch (com.khesam.dpop.ProofVerifier.NonceRequired expired) {
                    response.setHeader("DPoP-Nonce", android.challenge());
                    error(response, 400, "use_dpop_nonce");
                    return;
                } catch (IllegalArgumentException malformed) {
                    error(response, 400, "invalid_dpop_proof");
                    return;
                }
                try {
                    ScopedValue.where(AndroidExchange.REQUEST, proof).call(() -> {
                        chain.doFilter(request, response);
                        return null;
                    });
                } catch (RuntimeException | IOException | ServletException ex) {
                    throw ex;
                } catch (Exception ex) {
                    throw new ServletException(ex);
                }
            } else if (request.getHeader("DPoP") != null) {
                error(response, 400, "invalid_request");
            } else chain.doFilter(request, response);
        } catch (RuntimeException unavailable) {
            logger.error("Token exchange unavailable (" + unavailable.getClass().getSimpleName() + ")");
            if (!response.isCommitted()) error(response, 503, "temporarily_unavailable");
        }
    }

    private boolean supported(HttpServletRequest request) {
        if (request.getQueryString() != null || request.getContentType() == null
                || !request.getContentType().split(";", 2)[0].trim().equalsIgnoreCase("application/x-www-form-urlencoded")
                || request.getContentLengthLong() < 1 || request.getContentLengthLong() > 8192) return false;
        var headers = Collections.list(request.getHeaders("Authorization"));
        if (!headers.isEmpty() && (headers.size() != 1 || !headers.getFirst().matches("(?i)Basic [A-Za-z0-9+/]{1,512}={0,2}"))) return false;
        if ("refresh_token".equals(request.getParameter("grant_type"))) {
            boolean mobile = android != null && android.named(request) && headers.isEmpty();
            if ((!mobile && (!refreshEnabled || headers.size() != 1)) || request.getHeader("Cookie") != null
                    || request.getHeader("Transfer-Encoding") != null) return false;
            var allowed = new HashSet<>(Set.of("grant_type", "refresh_token", "scope"));
            if (mobile) allowed.add("client_id");
            var form = request.getParameterMap();
            if (!form.containsKey("refresh_token") || !allowed.containsAll(form.keySet())
                    || form.values().stream().anyMatch(values -> values.length != 1)
                    || !request.getParameter("refresh_token").matches("[A-Za-z0-9_-]{43}")) return false;
            // Validate before Spring converts the list to a Set and loses duplicate evidence.
            if (!form.containsKey("scope")) return true;
            String[] scopes = request.getParameter("scope").split(" ", -1);
            return scopes.length <= 32 && new HashSet<>(List.of(scopes)).size() == scopes.length
                    && Arrays.stream(scopes).allMatch(s -> !s.isEmpty() && s.length() <= 128
                        && s.chars().allMatch(ch -> ch >= 33 && ch <= 126 && ch != 34 && ch != 92));
        }
        if (NativeGrantAuthenticationToken.TYPE.getValue().equals(request.getParameter("grant_type"))) {
            if (!nativeEnabled || !headers.isEmpty() || request.getHeader("Cookie") != null
                    || request.getHeader("Transfer-Encoding") != null) return false;
            try {
                NativeForm.read(request, "token");
                return true;
            } catch (com.khesam.authentication.domain.DeviceDenied invalid) {
                return false;
            }
        }
        var expected = headers.isEmpty() ? PUBLIC : BASIC;
        if (!request.getParameterMap().keySet().equals(expected)) return false;
        for (String field : expected) {
            var values = request.getParameterValues(field);
            if (values.length != 1 || values[0].isBlank() || !values[0].chars().allMatch(c -> c >= 33 && c <= 126)) return false;
        }
        return "authorization_code".equals(request.getParameter("grant_type"))
                && (headers.size() == 1 || request.getParameter("client_id").length() <= 100)
                && request.getParameter("code").matches("[A-Za-z0-9_-]{1,256}")
                && request.getParameter("code_verifier").matches("[A-Za-z0-9._~-]{43,128}")
                && request.getParameter("redirect_uri").length() <= 1000;
    }

    public static void failure(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        var reason = ex instanceof OAuth2AuthenticationException oauth ? oauth.getError().getErrorCode() : "invalid_client";
        if ("invalid_client".equals(reason) && request.getHeader("Authorization") != null) {
            response.setHeader("WWW-Authenticate", "Basic realm=\"dezhban\"");
            error(response, 401, "invalid_client");
        } else if ("invalid_scope".equals(reason) || "invalid_request".equals(reason)) {
            error(response, 400, reason);
        } else error(response, 400, "invalid_client".equals(reason) ? "invalid_client" : "invalid_grant");
    }

    private static void error(HttpServletResponse response, int status, String error) throws IOException {
        response.resetBuffer();
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + error + "\"}");
    }
}
