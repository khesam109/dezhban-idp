package com.khesam.server.security.authorization;

import com.khesam.authentication.api.*;
import com.khesam.authentication.security.hardware.HardwareAuthentication;
import com.khesam.authentication.security.webauthn.DeviceAuthentication;
import com.khesam.grants.api.GrantStore;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.*;

import java.security.Principal;
import java.util.List;
import java.util.Map;

/** SAS verifies PKCE during client authentication. Looking up the challenge must never spend a code. */
public final class CodeLookup implements OAuth2AuthorizationService {
    public static final String AUDIENCE = "dezhban.audience";
    private final GrantStore store;
    private final RegisteredClientRepository clients;
    private final String endpoint;

    public CodeLookup(GrantStore store, RegisteredClientRepository clients, String endpoint) {
        this.store = store;
        this.clients = clients;
        this.endpoint = endpoint;
    }

    @Override public OAuth2Authorization findByToken(String code, OAuth2TokenType type) {
        if (type == null || !"code".equals(type.getValue())) return null;
        return store.find(code).map(row -> {
            var client = clients.findById(row.grant().registration().toString());
            return client == null ? null : restore(client, code, row);
        }).orElse(null);
    }

    OAuth2Authorization restore(RegisteredClient client, String code, GrantStore.Stored row) {
        var g = row.grant();
        var request = OAuth2AuthorizationRequest.authorizationCode().authorizationUri(endpoint)
                .clientId(g.client()).redirectUri(g.redirect()).scopes(g.scopes())
                .additionalParameters(Map.of("code_challenge", g.challenge(), "code_challenge_method", "S256")).build();
        return OAuth2Authorization.withRegisteredClient(client).id(g.id().toString())
                .principalName(g.proof().subject().toString()).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(g.scopes())
                .attributes(a -> { if (row.binding() != null) a.put(AndroidExchange.JKT, row.binding().jkt()); })
                .attribute(OAuth2AuthorizationRequest.class.getName(), request)
                .attribute(Principal.class.getName(), principal(g.proof())).attribute(AUDIENCE, g.audience())
                .token(new OAuth2AuthorizationCode(code, g.issued(), g.expires()),
                        m -> m.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, row.consumed())).build();
    }

    // Reconstruct just the saved proof. This object exists only during exchange, never in an HTTP session.
    static Authentication principal(GrantStore.Proof p) {
        return switch (p.method()) {
            case "PASSWORD" -> UsernamePasswordAuthenticationToken.authenticated(new PasswordPrincipal(p.subject(),
                    p.user(), p.authenticator(), p.authenticatedAt(), p.attempt(), p.correlation()), null,
                    List.of(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                            .issuedAt(p.authenticatedAt()).build()));
            case "WEBAUTHN" -> DeviceAuthentication.authenticated(new WebAuthnPrincipal(p.subject(),
                    p.user(), p.authenticator(), p.authenticatedAt(), p.attempt(), p.correlation()));
            case "HARDWARE_TOKEN" -> HardwareAuthentication.authenticated(new HardwarePrincipal(p.subject(),
                    p.user(), p.authenticator(), p.authenticatedAt(), p.attempt(), p.correlation()));
            default -> throw new IllegalStateException("Unsupported grant evidence");
        };
    }

    @Override public OAuth2Authorization findById(String id) { throw new UnsupportedOperationException(); }
    @Override public void save(OAuth2Authorization value) { throw new UnsupportedOperationException(); }
    @Override public void remove(OAuth2Authorization value) { throw new UnsupportedOperationException(); }
}
