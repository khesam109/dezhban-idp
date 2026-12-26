package com.khesam.server.web;

import com.khesam.server.security.browser.LoginFlowStore;
import com.khesam.authentication.api.*;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.util.HtmlUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import java.io.IOException;
import java.time.Clock;

@Controller
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class LoginController {
    private final LoginFlowStore flows;
    private final BrowserPages pages;
    private final String form;
    private final String account;

    private final WebAuthn devices;
    private final String script;
    private final Clock clock;

    public LoginController(LoginFlowStore flows, BrowserPages pages, ObjectProvider<WebAuthn> provider,
                           Clock clock) throws IOException {
        this.devices = provider.getIfAvailable();
        this.clock = clock;
        script = devices == null ? "" : BrowserPages.template("device");
        this.flows = flows;
        this.pages = pages;
        form = BrowserPages.template("login") + script;
        account = BrowserPages.template("account");
    }

    @GetMapping("/login")
    public void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var reference = flows.start(request.getSession(false));
        if (reference == null) {
            response.setStatus(429);
            return;
        }
        pages.render(request, response, form.replace("{{error}}", "").replace("{{flow}}", reference));
    }

    String mobileForm() { return form.replace("{{error}}", ""); }

    public void retry(HttpServletRequest request, HttpServletResponse response, String reference,
                      String clientId, boolean enrolling) throws IOException {
        // Only the previously claimed server-generated UUID is reused. Never echo a submitted identifier.
        String retry = (enrolling ? BrowserPages.template("login") : form).replace("{{error}}", "<p role=\"alert\">Sign-in failed. Check your details or try again later.</p>");
        if (clientId != null) retry = BrowserPages.withClient(retry, clientId);
        pages.render(request, response, retry.replace("{{flow}}", reference));
    }

    @GetMapping("/account")
    public void account(HttpServletRequest request, HttpServletResponse response,
                        @AuthenticationPrincipal MobilePrincipal proof) throws IOException {
        var content = new StringBuilder(account);
        if (devices != null) {
            if (proof instanceof PasswordPrincipal && clock.instant().isBefore(proof.authenticatedAt().plusSeconds(300))) {
                content.append(BrowserPages.template("offer"));
            }
            for (var device : devices.devices(proof)) {
                content.append("<h2>").append(HtmlUtils.htmlEscape(device.label())).append("</h2><p>")
                        .append(device.status()).append(" · Added ").append(device.created())
                        .append("</p><p>Last sign-in ").append(device.lastUsed() == null ? "never" : device.lastUsed())
                        .append("</p>");
                if (device.status() != AuthenticatorStatus.REVOKED) {
                    content.append("<button data-revoke='").append(device.id())
                            .append("'>Revoke and sign out</button>");
                }
            }
            content.append(script);
        }
        pages.render(request, response, content.toString());
    }

}
