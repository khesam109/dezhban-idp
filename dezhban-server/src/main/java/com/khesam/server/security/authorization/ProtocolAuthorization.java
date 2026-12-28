package com.khesam.server.security.authorization;

import org.springframework.security.oauth2.server.authorization.*;

/**
 * Per-provider invocation only. Spring may call save even when rejecting a grant.
 * Stage its result until the provider returns successfully. Only the enclosing
 * use case may commit the allowed state transition to Oracle.
 */
final class ProtocolAuthorization implements OAuth2AuthorizationService {
    private final OAuth2Authorization source;
    private OAuth2Authorization result;

    ProtocolAuthorization(OAuth2Authorization source) { this.source = source; }

    @Override public OAuth2Authorization findByToken(String token, OAuth2TokenType type) {
        if (source == null || type == null) return null;
        if (OAuth2TokenType.REFRESH_TOKEN.equals(type)) {
            var refresh = source.getRefreshToken();
            return refresh != null && refresh.getToken().getTokenValue().equals(token) ? source : null;
        }
        if (!"code".equals(type.getValue()) || source.getToken(OAuth2AuthorizationCode.class) == null) return null;
        return source.getToken(OAuth2AuthorizationCode.class).getToken().getTokenValue().equals(token) ? source : null;
    }

    @Override public void save(OAuth2Authorization value) {
        if (result != null || (source != null && !source.getId().equals(value.getId()))) {
            throw new IllegalStateException("Unexpected grant transition");
        }
        result = value;
    }

    OAuth2Authorization saved() {
        if (result == null) throw new IllegalStateException("Missing authorization");
        return result;
    }

    @Override public OAuth2Authorization findById(String id) { throw new UnsupportedOperationException(); }
    @Override public void remove(OAuth2Authorization value) { throw new UnsupportedOperationException(); }
}
