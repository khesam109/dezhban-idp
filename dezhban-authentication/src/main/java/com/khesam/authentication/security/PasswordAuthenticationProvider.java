package com.khesam.authentication.security;

import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.application.PasswordLogin;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.stereotype.Component;

import java.util.List;

/** The browser integration will attach a server-resolved LoginContext, never a form client_id. */
@Component
public final class PasswordAuthenticationProvider implements AuthenticationProvider {
    private final PasswordLogin login;

    public PasswordAuthenticationProvider(PasswordLogin login) {
        this.login = login;
    }

    @Override
    public boolean supports(Class<?> type) {
        return type == UsernamePasswordAuthenticationToken.class;
    }

    @Override
    public Authentication authenticate(Authentication input) {
        if (!supports(input.getClass())) return null;
        var request = (UsernamePasswordAuthenticationToken) input;
        try {
            var context = request.getDetails() instanceof LoginContext trusted ? trusted : LoginContext.direct();
            String raw = request.getCredentials() instanceof String password ? password : null;
            var principal = login.authenticate(request.getName(), raw, context)
                    .orElseThrow(() -> new BadCredentialsException("Authentication failed"));
            // Password evidence grants no roles, OAuth scopes or Sokan privileges.
            var factor = FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    .issuedAt(principal.authenticatedAt()).build();
            var result = UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of(factor));
            result.setDetails(context);
            return result;
        } catch (PasswordLogin.Unavailable unavailable) {
            throw new InternalAuthenticationServiceException("Authentication unavailable");
        } finally {
            request.eraseCredentials();
        }
    }
}
