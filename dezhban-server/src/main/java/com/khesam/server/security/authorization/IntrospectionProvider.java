package com.khesam.server.security.authorization;

import com.khesam.clients.api.Introspectors;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.*;

import java.util.*;

public final class IntrospectionProvider implements AuthenticationProvider {
    private final TokenActivity activity;
    private final Introspectors callers;
    private final String issuer;

    public IntrospectionProvider(TokenActivity activity, Introspectors callers, String issuer) {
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
        var result = activity.inspect(request.getToken(), api.caller.audience()).map(row ->
                OAuth2TokenIntrospection.builder(true).tokenType("Bearer").clientId(row.client())
                        .subject(row.proof().subject().toString()).issuer(issuer).audience(row.audience())
                        .scopes(values -> values.addAll(new TreeSet<>(row.scopes())))
                        .issuedAt(row.token().issued()).expiresAt(row.token().expires())
                        .id(row.token().jti().toString()).build()
        ).orElseGet(() -> OAuth2TokenIntrospection.builder(false).build());
        if (!callers.current(api.caller)) throw denied();
        return new OAuth2TokenIntrospectionAuthenticationToken(request.getToken(), api, result);
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }
}
