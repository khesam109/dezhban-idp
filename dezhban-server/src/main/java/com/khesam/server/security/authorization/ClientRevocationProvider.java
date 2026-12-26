package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.TokenLifecycle;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;

import java.util.UUID;

public final class ClientRevocationProvider implements AuthenticationProvider {
    private final AccessTokenVerifier verifier;
    private final TokenLifecycle tokens;
    private final LifecycleAdmissionFilter admission;

    public ClientRevocationProvider(AccessTokenVerifier verifier, TokenLifecycle tokens, LifecycleAdmissionFilter admission) {
        this.verifier = verifier;
        this.tokens = tokens;
        this.admission = admission;
    }

    @Override public boolean supports(Class<?> type) { return type == OAuth2TokenRevocationAuthenticationToken.class; }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2TokenRevocationAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken caller) || !caller.isAuthenticated()
                || !ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(caller.getClientAuthenticationMethod()))
            throw denied();
        var client = caller.getRegisteredClient();
        if (client == null || !ClientCategory.SOKAN.name().equals(
                client.getClientSettings().getSetting(DezhbanRegisteredClients.CATEGORY))) throw denied();
        admission.admitCaller(client.getClientId());
        // Withdrawal must remain possible after a permission change. Check ownership independently of activity.
        var row = verifier.find(request.getToken(), null).orElse(null);
        if (row == null) return request; // RFC 7009 gives unknown and already-revoked tokens the same empty success.
        var id = UUID.fromString(client.getId());
        if (!id.equals(row.registration()) || !client.getClientId().equals(row.client())) throw denied();
        Long revision = client.getClientSettings().getSetting(DezhbanRegisteredClients.REVISION);
        if (revision == null) throw denied();
        tokens.revoke(row, id, revision);
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, request.getToken(),
                row.token().issued(), row.token().expires(), row.scopes());
        return new OAuth2TokenRevocationAuthenticationToken(token, caller);
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }
}
