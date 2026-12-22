package com.khesam.authentication.security.webauthn;

import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.api.WebAuthn;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("webauthn & !migrate")
public final class DeviceAuthenticationProvider implements AuthenticationProvider {
    private final WebAuthn devices;

    public DeviceAuthenticationProvider(WebAuthn devices) { this.devices = devices; }

    @Override public boolean supports(Class<?> type) { return type == DeviceAuthentication.class; }

    @Override public Authentication authenticate(Authentication input) {
        if (!(input instanceof DeviceAuthentication request)) return null;
        try {
            if (!(request.getDetails() instanceof LoginContext context)) throw new WebAuthn.Denied();
            return DeviceAuthentication.authenticated(devices.login(context, request.binding(), request.getCredentials()));
        } catch (WebAuthn.Denied invalid) {
            throw new BadCredentialsException("Authentication failed");
        } catch (RuntimeException unavailable) {
            throw new InternalAuthenticationServiceException("Authentication unavailable");
        } finally {
            request.eraseCredentials();
        }
    }
}
