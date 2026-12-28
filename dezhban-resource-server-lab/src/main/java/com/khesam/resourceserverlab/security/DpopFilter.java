package com.khesam.resourceserverlab.security;

import com.khesam.dpop.ProofVerifier;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.introspection.*;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.Collections;

/** DPoP requires the actual request and authenticated online replay admission before dispatch. */
public final class DpopFilter extends OncePerRequestFilter {
    private final ProofVerifier verifier = new ProofVerifier(Clock.systemUTC());
    private final DezhbanOpaqueTokenIntrospector introspector;
    private final URI origin;

    public DpopFilter(String configured, DezhbanOpaqueTokenIntrospector introspector) {
        this.introspector = introspector;
        origin = configured.isEmpty() ? null : URI.create(configured);
        if (origin != null && (!"https".equals(origin.getScheme()) || origin.getHost() == null
                || origin.getRawUserInfo() != null || !origin.getRawPath().isEmpty()
                || origin.getRawQuery() != null || origin.getRawFragment() != null
                || origin.getPort() == 0 || origin.getPort() > 65535))
            throw new IllegalArgumentException("Expected HTTPS banking origin");
    }

    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var headers = Collections.list(request.getHeaders("Authorization"));
        var proofs = Collections.list(request.getHeaders("DPoP"));
        boolean dpop = headers.size() == 1 && headers.getFirst().regionMatches(true, 0, "DPoP ", 0, 5);
        if (!dpop && proofs.isEmpty()) {
            chain.doFilter(request, response);
            return;
        }
        response.setHeader("Cache-Control", "no-store");
        if (!dpop || origin == null || !request.isSecure() || !origin.getHost().equalsIgnoreCase(request.getServerName())
                || request.getServerPort() != (origin.getPort() < 0 ? 443 : origin.getPort())
                || request.getQueryString() != null || request.getContentLengthLong() > 0
                || request.getHeader("Transfer-Encoding") != null || headers.getFirst().length() > 12293
                || !headers.getFirst().substring(5).matches("[A-Za-z0-9._-]+")) {
            response.setStatus(400);
            return;
        }
        var token = headers.getFirst().substring(5);
        try {
            var proof = verifier.verify(proofs, request.getMethod(), origin + request.getRequestURI(), token);
            var user = introspector.introspect(token, proof);
            var context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(new PreAuthenticatedAuthenticationToken(user, null, user.getAuthorities()));
            SecurityContextHolder.setContext(context);
        } catch (ProofVerifier.NonceRequired expired) {
            response.setHeader("DPoP-Nonce", verifier.challenge());
            reject(response, "use_dpop_nonce");
            return;
        } catch (IllegalArgumentException | BadOpaqueTokenException invalid) {
            reject(response, "invalid_token");
            return;
        } catch (OAuth2IntrospectionException unavailable) {
            response.setStatus(503);
            return;
        }
        // The existing Bearer converter ignores the DPoP scheme. Both paths use the same endpoint authorities.
        chain.doFilter(request, response);
    }

    private static void reject(HttpServletResponse response, String code) {
        response.setHeader("WWW-Authenticate", "DPoP error=\"" + code + "\"");
        response.setStatus(401);
    }
}
