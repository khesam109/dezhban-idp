package com.khesam.server.security.authorization;

import com.khesam.authentication.domain.DeviceDenied;
import com.khesam.grants.api.*;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.*;

import java.time.Instant;
import java.util.*;
import static java.time.temporal.ChronoUnit.SECONDS;

public final class NativeGrantAuthenticationProvider implements AuthenticationProvider {
    /** Request-local SAS subject. No password authority or browser authentication is implied. */
    private static final class DeviceSubject extends AbstractAuthenticationToken {
        private final String subject;
        DeviceSubject(String subject) {
            super(List.of());
            this.subject = subject;
            setAuthenticated(true);
        }
        @Override public String getPrincipal() { return subject; }
        @Override public Object getCredentials() { return null; }
    }

    private final NativeFlowService flows;
    private final JwtGenerator generator;
    private final String kid;
    private final AndroidExchange android;

    public NativeGrantAuthenticationProvider(NativeFlowService flows, JwtGenerator generator, String kid, AndroidExchange android) {
        this.android = android;
        this.flows = flows;
        this.generator = generator;
        this.kid = kid;
    }

    @Override public boolean supports(Class<?> type) { return type == NativeGrantAuthenticationToken.class; }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (NativeGrantAuthenticationToken) authentication;
        var caller = (NativeClientAuthenticationProvider.Installed) request.getPrincipal();
        try {
            if (!caller.isAuthenticated()) throw new IllegalArgumentException();
            var flow = caller.verified.flow();
            var binding = flow.dpop();
            if ((binding != null) != CodeIssuer.android(caller.getRegisteredClient())
                    || (binding != null) != AndroidExchange.REQUEST.isBound()) throw new IllegalArgumentException();
            var time = binding == null ? null : android.claim(flow.registration(), binding);
            var grant = flows.authorize(caller.verified);
            var id = UUID.randomUUID();
            var deadline = binding == null ? null : grant.decision().authenticatedAt().plusSeconds(3600);
            var next = deadline == null ? null : new RefreshStore.Successor(deadline);
            var candidate = sign(generator, kid, request, caller, id, grant.decision().subject(), grant.audience(),
                    caller.verified.request().scopes(), binding, deadline, next);
            flows.commit(grant, id, candidate.metadata(), next, time);
            return candidate.response();
        } catch (IllegalArgumentException | DeviceDenied denied) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
        }
    }

    record Candidate(GrantStore.Access metadata, OAuth2AccessTokenAuthenticationToken response) {}

    static Candidate sign(JwtGenerator generator, String kid, OAuth2AuthorizationGrantAuthenticationToken request,
                          OAuth2ClientAuthenticationToken caller, UUID id, UUID user, String audience, Set<String> scopes,
                          GrantStore.Binding binding, Instant deadline, RefreshStore.Successor next) {
        var client = caller.getRegisteredClient();
        var subject = user.toString();
        var authorization = OAuth2Authorization.withRegisteredClient(client).id(id.toString())
                .principalName(subject).authorizationGrantType(NativeGrantAuthenticationToken.TYPE).authorizedScopes(scopes)
                .attribute(CodeLookup.AUDIENCE, audience);
        if (binding != null) authorization.attribute(AndroidExchange.JKT, binding.jkt())
                .attribute(RefreshExchangeProvider.CEILING, deadline.truncatedTo(SECONDS));
        var context = DefaultOAuth2TokenContext.builder().registeredClient(client).principal(new DeviceSubject(subject))
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorization(authorization.build()).authorizedScopes(scopes).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(request.getGrantType()).authorizationGrant(request).build();
        var jwt = Objects.requireNonNull(generator.generate(context));
        var metadata = new GrantStore.Access(UUID.fromString(jwt.getId()), kid,
                jwt.getIssuedAt().truncatedTo(SECONDS), jwt.getExpiresAt().truncatedTo(SECONDS));
        var type = binding == null ? OAuth2AccessToken.TokenType.BEARER : OAuth2AccessToken.TokenType.DPOP;
        var token = new OAuth2AccessToken(type, jwt.getTokenValue(), metadata.issued(), metadata.expires(), scopes);
        var refresh = next == null ? null : new OAuth2RefreshToken(next.secret(), metadata.issued());
        return new Candidate(metadata, new OAuth2AccessTokenAuthenticationToken(client, caller, token, refresh));
    }
}
