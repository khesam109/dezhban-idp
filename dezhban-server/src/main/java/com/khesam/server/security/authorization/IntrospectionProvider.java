package com.khesam.server.security.authorization;

import com.khesam.clients.api.Introspectors;
import com.khesam.clients.security.AndroidPilot;
import com.khesam.grants.api.DpopStore;
import com.khesam.grants.api.TokenLifecycle;
import java.time.Instant;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.*;

import java.util.*;
import java.util.function.Consumer;

public final class IntrospectionProvider implements AuthenticationProvider {
    private final TokenActivity activity;
    private final Introspectors callers;
    private final String issuer;

    private final AndroidPilot pilot;
    private final DpopStore proofs;
    private final Consumer<Boolean> decisions;

    public IntrospectionProvider(TokenActivity activity, Introspectors callers, String issuer,
                                 AndroidPilot pilot, DpopStore proofs, Consumer<Boolean> decisions) {
        this.decisions = decisions;
        this.pilot = pilot;
        this.proofs = proofs;
        this.activity = activity;
        this.callers = callers;
        this.issuer = issuer;
    }

    private static final class ResourceServer extends AbstractAuthenticationToken {
        private final Introspectors.Caller caller;
        ResourceServer(Introspectors.Caller caller) {
            super(List.of());
            this.caller = caller;
            setAuthenticated(true);
        }
        @Override public Object getCredentials() { return null; }
        @Override public String getPrincipal() { return caller.id(); }
    }

    /** This chain deliberately has no fallback to the ordinary OAuth client repository. */
    public AuthenticationProvider callerAuthentication(LifecycleAdmissionFilter admission) {
        return new AuthenticationProvider() {
            @Override public boolean supports(Class<?> type) { return type == OAuth2ClientAuthenticationToken.class; }

            @Override public Authentication authenticate(Authentication request) {
                var basic = (OAuth2ClientAuthenticationToken) request;
                if (!ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(basic.getClientAuthenticationMethod()))
                    throw denied();
                var caller = callers.authenticate((String) basic.getPrincipal(), (String) basic.getCredentials())
                        .orElseThrow(IntrospectionProvider::denied);
                admission.admitCaller(caller.id());
                return new ResourceServer(caller);
            }
        };
    }

    @Override public boolean supports(Class<?> type) { return type == OAuth2TokenIntrospectionAuthenticationToken.class; }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof ResourceServer api) || !api.isAuthenticated()) throw denied();
        var result = activity.inspect(request.getToken(), api.caller.audience())
                .filter(row -> admit(row, api.caller, request.getAdditionalParameters())).map(row -> {
            var status = OAuth2TokenIntrospection.builder(true).clientId(row.client())
                        .subject(row.proof().subject().toString()).issuer(issuer).audience(row.audience())
                        .scopes(values -> values.addAll(new TreeSet<>(row.scopes())))
                        .issuedAt(row.token().issued()).expiresAt(row.token().expires())
                        .id(row.token().jti().toString());
            if (row.binding() == null) return status.tokenType("Bearer").build();
            return status.tokenType("DPoP").claim("cnf", Map.of("jkt", row.binding().jkt())).build();
        }).orElseGet(() -> OAuth2TokenIntrospection.builder(false).build());
        if (!callers.current(api.caller)) throw denied();
        // An inactive response is also HTTP 200. Only record a decision after the final caller check.
        decisions.accept(result.isActive());
        return new OAuth2TokenIntrospectionAuthenticationToken(request.getToken(), api, result);
    }

    private boolean admit(TokenLifecycle.Issued row, Introspectors.Caller api, Map<String,Object> fields) {
        if (row.binding() == null) return !fields.containsKey("dpop_jkt");
        if (pilot == null || !pilot.apiId().equals(api.id()) || !pilot.clientId().equals(row.client())
                || pilot.revision() != row.revision() || !row.binding().jkt().equals(fields.get("dpop_jkt"))
                || !(fields.get("dpop_jti_digest") instanceof String digest) || !digest.matches("[A-Za-z0-9_-]{43}")
                || !(fields.get("dpop_iat") instanceof String time) || !time.matches("[0-9]{10}")) return false;
        var raw = Base64.getUrlDecoder().decode(digest);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(digest)) return false;
        return callers.current(api) && proofs.claim(row.binding().jkt(), digest, Instant.ofEpochSecond(Long.parseLong(time)));
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }
}
