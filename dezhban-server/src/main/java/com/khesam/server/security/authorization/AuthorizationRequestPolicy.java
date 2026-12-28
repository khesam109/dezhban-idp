package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.AuthorizationFlow;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.server.security.browser.BrowserPolicy;
import com.khesam.server.security.browser.BrowserThrottle;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.*;

import static com.khesam.clients.api.ClientCategory.*;

/** Reject unsupported request shapes before SAS conversion, client lookup or session allocation. */
public final class AuthorizationRequestPolicy extends OncePerRequestFilter {
    private static final Set<String> FIELDS = Set.of("client_id", "response_type", "redirect_uri", "state",
            "scope", "code_challenge", "code_challenge_method");
    private final OAuth2AuthorizationCodeRequestAuthenticationValidator defaults =
            new OAuth2AuthorizationCodeRequestAuthenticationValidator();
    private final BrowserThrottle throttle;
    private final BrowserPolicy policy;
    private final Clock clock;
    private final URI issuer;
    private final boolean hardware;
    private final boolean issuing;
    private final boolean consent;
    private final NativeFlowService nativeFlows;

    public AuthorizationRequestPolicy(URI issuer, BrowserPolicy policy, Clock clock, boolean hardware, boolean issuing,
                                      NativeFlowService nativeFlows, boolean consent) {
        this.consent = issuing && consent;
        this.nativeFlows = nativeFlows;
        this.issuing = issuing;
        this.issuer = issuer;
        this.policy = policy;
        this.clock = clock;
        this.hardware = hardware;
        this.throttle = new BrowserThrottle(clock);
    }

    public static URI issuer(String value) {
        URI uri = URI.create(value);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || !uri.getRawPath().isEmpty() || uri.getRawQuery() != null || uri.getRawFragment() != null
                || uri.getPort() == 0 || uri.getPort() > 65535 || uri.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Expected an HTTPS issuer origin without path or user info");
        }
        return uri;
    }

    public static boolean matchesOrigin(URI issuer, HttpServletRequest request) {
        return request.isSecure() && "https".equals(request.getScheme())
                && issuer.getHost().equalsIgnoreCase(request.getServerName())
                && request.getServerPort() == (issuer.getPort() < 0 ? 443 : issuer.getPort())
                && request.getContextPath().isEmpty();
    }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
        if (!matchesOrigin(issuer, request) || !"/oauth2/authorize".equals(request.getRequestURI())) {
            response.setStatus(403);
            return;
        }
        if (throttle.admit("authorize", request.getRemoteAddr(), policy.formsPerMinute()) == null) {
            response.setStatus(429);
            return;
        }
        try {
            if (!supported(request)) {
                response.setStatus(400);
                return;
            }
        } catch (IllegalArgumentException | IllegalStateException malformed) {
            response.setStatus(400);
            return;
        }
        try {
            chain.doFilter(request, response);
        } catch (TooManyActiveSessionsException capacity) {
            response.setHeader("Retry-After", "60");
            response.setStatus(503);
        } catch (RuntimeException unavailable) {
            // Do not log request URLs, OAuth state, JDBC details or verifier material.
            logger.error("Authorization unavailable (" + unavailable.getClass().getSimpleName() + ")");
            if (!response.isCommitted()) response.setStatus(503);
        }
    }

    private boolean supported(HttpServletRequest request) {
        String query = request.getQueryString();
        if (query == null || query.length() > 8192 || !query.chars().allMatch(c -> c >= 33 && c <= 126)
                || request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) return false;
        // SAS identifies query parameters by name. Require literal standard names and reject
        // encoded aliases, duplicate inputs and empty segments before comparing decoded values.
        Set<String> names = new HashSet<>();
        for (String part : query.split("&", -1)) {
            int equals = part.indexOf('=');
            if (equals <= 0 || !names.add(part.substring(0, equals))) return false;
        }
        var expected = new HashSet<>(FIELDS);
        if (names.contains("dezhban_enrollment") && nativeFlows != null && nativeFlows.available()) {
            expected.add("dezhban_enrollment");
            if (names.contains("dpop_jkt")) expected.add("dpop_jkt");
        }
        if (!expected.equals(names) || !expected.equals(request.getParameterMap().keySet())) return false;
        for (String field : expected) {
            String[] values = request.getParameterValues(field);
            if (values == null || values.length != 1 || values[0].isBlank()
                    || !values[0].chars().allMatch(c -> c >= 32 && c <= 126)) return false;
        }
        String[] scopes = request.getParameter("scope").split(" ", -1);
        if (scopes.length > 32 || new HashSet<>(List.of(scopes)).size() != scopes.length
                || Arrays.stream(scopes).anyMatch(s -> s.isEmpty() || s.length() > 128 || s.equals("openid"))) return false;
        String challenge = request.getParameter("code_challenge");
        return "code".equals(request.getParameter("response_type"))
                && "S256".equals(request.getParameter("code_challenge_method"))
                && request.getParameter("state").length() <= 512
                && request.getParameter("client_id").length() <= 100
                && request.getParameter("redirect_uri").length() <= 1000
                && challenge.matches("[A-Za-z0-9_-]{43}")
                && challenge.equals(Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getUrlDecoder().decode(challenge)));
    }

    /** The configurer replaces its redirect/scope validator when a custom one is supplied. */
    public void validate(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        defaults.accept(context);
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        var client = context.getRegisteredClient();
        var settings = client.getClientSettings();
        String category = settings.getSetting(DezhbanRegisteredClients.CATEGORY);
        Long revision = settings.getSetting(DezhbanRegisteredClients.REVISION);
        if ((issuing && !CodeIssuer.supported(client, request.getRedirectUri())) || revision == null || (!FIRST_PARTY_MOBILE.name().equals(category) && !(hardware && SOKAN.name().equals(category)))
                || (settings.isRequireAuthorizationConsent() && (!consent
                    || request.getAdditionalParameters().containsKey("dezhban_enrollment"))) || !settings.isRequireProofKey()
                || request.getRedirectUri() == null || !client.getRedirectUris().contains(request.getRedirectUri())
                || request.getScopes().isEmpty() || !client.getClientId().equals(request.getClientId())) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error("invalid_request"), request);
        }
        var start = clock.instant();
        // This token is still undergoing pre-validation. Only the downstream filter may
        // publish its minimal details, after Spring also accepts the PKCE challenge.
        try {
            var marker = (String) request.getAdditionalParameters().get("dezhban_enrollment");
            var binding = issuing ? new AuthorizationFlow.ReturnBinding(request.getState(),
                    (String) request.getAdditionalParameters().get("code_challenge"),
                    marker == null ? null : NativeRequest.uuid(marker)) : null;
            var flow = new AuthorizationFlow(UUID.fromString(client.getId()), client.getClientId(), revision,
                    ClientCategory.valueOf(category), request.getRedirectUri(), request.getScopes(), start,
                    start.plus(policy.flowLifetime()), binding, false);
            var jkt = request.getAdditionalParameters().get("dpop_jkt");
            NativeRequest.check(CodeIssuer.android(client) == (jkt != null) && (jkt == null || flow.enrolling()));
            if (flow.enrolling()) {
                var verified = nativeFlows.browser(flow).dpop();
                NativeRequest.check(java.util.Objects.equals(jkt, verified == null ? null : verified.jkt()));
            }
            request.setDetails(flow);
        } catch (IllegalArgumentException | com.khesam.authentication.domain.DeviceDenied invalid) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error("invalid_request"), request);
        }
    }
}
