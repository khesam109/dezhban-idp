package com.khesam.server.security.authorization;

import com.khesam.authentication.domain.DeviceDenied;
import com.khesam.grants.api.GrantStore;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.*;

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

    public NativeGrantAuthenticationProvider(NativeFlowService flows, JwtGenerator generator, String kid) {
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
            var grant = flows.authorize(caller.verified);
            var client = caller.getRegisteredClient();
            var scopes = caller.verified.request().scopes();
            var id = UUID.randomUUID();
            // The token subject is the verified human. SAS still needs the client principal in its response.
            var subject = grant.decision().subject().toString();
            var user = new DeviceSubject(subject);
            var authorization = OAuth2Authorization.withRegisteredClient(client).id(id.toString())
                    .principalName(subject).authorizationGrantType(request.getGrantType()).authorizedScopes(scopes)
                    .attribute(CodeLookup.AUDIENCE, grant.audience()).build();
            var context = DefaultOAuth2TokenContext.builder().registeredClient(client).principal(user)
                    .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                    .authorization(authorization).authorizedScopes(scopes).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                    .authorizationGrantType(request.getGrantType()).authorizationGrant(request).build();
            var jwt = Objects.requireNonNull(generator.generate(context));
            var metadata = new GrantStore.Access(UUID.fromString(jwt.getId()), kid,
                    jwt.getIssuedAt().truncatedTo(SECONDS), jwt.getExpiresAt().truncatedTo(SECONDS));
            flows.commit(grant, id, metadata);
            var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(),
                    metadata.issued(), metadata.expires(), scopes);
            return new OAuth2AccessTokenAuthenticationToken(client, caller, token);
        } catch (IllegalArgumentException | DeviceDenied denied) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
        }
    }
}
