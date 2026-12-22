package com.khesam.server.web;

import com.khesam.authentication.api.MobilePrincipal;
import com.khesam.authentication.api.WebAuthn;
import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Base64;

import static com.khesam.server.security.browser.DeviceLoginFilter.*;

@RestController
@RequestMapping("/webauthn")
@Profile("webauthn & !migrate")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
final class DeviceController {
    private static final String PENDING = DeviceController.class.getName() + ".candidate";
    private final WebAuthn devices;
    private final LoginFlowStore flows;

    DeviceController(WebAuthn devices, LoginFlowStore flows) {
        this.devices = devices;
        this.flows = flows;
    }

    record Options(String id, String challenge, String rpId, String userHandle, String allowId) {
        private static String encode(byte[] bytes) {
            return bytes == null ? null : Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        }

        static Options from(WebAuthn.Options options) {
            return new Options(options.id(), encode(options.challenge()), options.rpId(),
                    encode(options.userHandle()), encode(options.allowId()));
        }
    }

    @PostMapping("/options")
    Options login(HttpServletRequest request) {
        var correlation = flows.correlation(request.getSession(false), field(request, "flow"));
        if (correlation == null) throw new WebAuthn.Denied();
        return Options.from(devices.beginLogin(correlation, LoginFlowStore.binding(request)));
    }

    @PostMapping("/register")
    Options register(@AuthenticationPrincipal MobilePrincipal owner, HttpServletRequest request) {
        return Options.from(devices.beginRegistration(owner, LoginFlowStore.binding(request)));
    }

    @PostMapping("/verify")
    Options verify(@AuthenticationPrincipal MobilePrincipal owner, HttpServletRequest request) {
        var creation = new WebAuthn.Creation(field(request, "id"), field(request, "rawId"),
                field(request, "clientData"), field(request, "attestation"), field(request, "attachment"));
        var candidate = devices.verifyRegistration(owner, LoginFlowStore.binding(request), creation);
        // Keep at most one bounded candidate. A newer tab supersedes the older confirmation.
        var session = request.getSession(false);
        synchronized (session) { session.setAttribute(PENDING, candidate); }
        return Options.from(candidate.confirmation());
    }

    @PostMapping("/confirm")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void confirm(@AuthenticationPrincipal MobilePrincipal owner, HttpServletRequest request) {
        var assertion = assertion(request);
        var session = request.getSession(false);
        WebAuthn.Candidate candidate;
        synchronized (session) {
            candidate = (WebAuthn.Candidate) session.getAttribute(PENDING);
            if (candidate != null && candidate.confirmation().id().equals(assertion.id())) session.removeAttribute(PENDING);
            else candidate = null;
        }
        devices.confirm(owner, LoginFlowStore.binding(request), candidate, assertion,
                () -> request.getSession(false) == session && request.isRequestedSessionIdValid());
    }

    @PostMapping("/revoke")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void revoke(@AuthenticationPrincipal MobilePrincipal owner, HttpServletRequest request) {
        devices.revoke(owner, Long.parseLong(field(request, "device")));
        request.getSession(false).invalidate();
    }

    @ExceptionHandler({WebAuthn.Denied.class, NumberFormatException.class})
    @ResponseStatus(HttpStatus.FORBIDDEN)
    void rejected() {}

    @ExceptionHandler(RuntimeException.class)
    @ResponseStatus(HttpStatus.SERVICE_UNAVAILABLE)
    void unavailable() {}
}
