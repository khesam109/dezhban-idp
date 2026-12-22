package com.khesam.server.security.browser;

import com.khesam.authentication.api.HardwarePrincipal;
import com.khesam.authentication.api.PasswordPrincipal;
import com.khesam.authentication.api.WebAuthnPrincipal;
import com.khesam.authentication.security.hardware.HardwareAuthentication;
import com.khesam.authentication.security.webauthn.DeviceAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

/** Persist a fresh object graph. ProviderManager can copy request details even after credentials are erased. */
public class BrowserSecurityContextRepository extends HttpSessionSecurityContextRepository {
    public BrowserSecurityContextRepository() {
        setAllowSessionCreation(false);
        setDisableUrlRewriting(true);
    }

    @Override
    public void saveContext(SecurityContext context, HttpServletRequest request, HttpServletResponse response) {
        var authentication = context.getAuthentication();
        if (authentication == null) {
            super.saveContext(context, request, response);
            return;
        }
        var login = BrowserLoginCompletion.current(request);
        if (login == null || login.proof == null || authentication.getPrincipal() != login.proof || !authentication.isAuthenticated()) {
            throw new IllegalStateException("Unexpected browser proof");
        }
        var minimal = SecurityContextHolder.createEmptyContext();
        minimal.setAuthentication(switch (login.proof) {
            case HardwarePrincipal hardware -> HardwareAuthentication.authenticated(hardware);
            case WebAuthnPrincipal device -> DeviceAuthentication.authenticated(device);
            case PasswordPrincipal password -> UsernamePasswordAuthenticationToken.authenticated(
                    password, null, authentication.getAuthorities());
        });
        super.saveContext(minimal, request, response);
        // saveContext may legitimately do nothing if the session disappeared during verification.
        if (request.getSession(false) != login.claim.session
                || login.claim.session.getAttribute(SPRING_SECURITY_CONTEXT_KEY) != minimal) {
            throw new IllegalStateException("Missing saved context");
        }
        login.saved = true;
    }
}
