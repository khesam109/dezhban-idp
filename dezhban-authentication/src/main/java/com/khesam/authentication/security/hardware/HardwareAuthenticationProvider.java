package com.khesam.authentication.security.hardware;

import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.domain.HardwareDenial;
import static com.khesam.authentication.domain.LoginReason.INVALID_CHALLENGE;
import com.khesam.authentication.api.HardwareTokens;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("hardware & !migrate & !hardware-provision")
public final class HardwareAuthenticationProvider implements AuthenticationProvider {
    private final HardwareTokens hardware;

    public HardwareAuthenticationProvider(HardwareTokens hardware) { this.hardware = hardware; }

    @Override public boolean supports(Class<?> type) { return type == HardwareAuthentication.class; }

    @Override public Authentication authenticate(Authentication input) {
        if (!(input instanceof HardwareAuthentication request)) return null;
        try {
            if (!(request.getDetails() instanceof LoginContext context)) throw new HardwareDenial(INVALID_CHALLENGE);
            return HardwareAuthentication.authenticated(hardware.verify(context, request.binding(), request.getCredentials()));
        } catch (HardwareDenial invalid) {
            throw new BadCredentialsException("Authentication failed");
        } catch (RuntimeException unavailable) {
            throw new InternalAuthenticationServiceException("Authentication unavailable");
        } finally {
            request.eraseCredentials();
        }
    }
}
