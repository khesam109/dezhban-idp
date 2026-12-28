package com.khesam.server.web;

import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.server.security.authorization.DelegationDecision;
import com.khesam.server.security.authorization.CodeIssuer;
import com.khesam.server.security.authorization.ConsentService;
import com.khesam.grants.api.ConsentStore;
import org.springframework.beans.factory.ObjectProvider;
import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;

@Controller
@Profile("(authorization-lab | authorization-code) & !migrate & !hardware-provision")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@RequestMapping("/authorization")
final class AuthorizationLabController {
    private final LoginFlowStore flows;
    private final BrowserPages pages;
    private final DelegationDecision decision;
    private final CodeIssuer issuer;
    private final ConsentService consent;
    private final String mobile;
    private final String sokan;

    AuthorizationLabController(LoginFlowStore flows, BrowserPages pages, DelegationDecision decision,
                               LoginController login, ObjectProvider<CodeIssuer> issuer,
                               ObjectProvider<ConsentService> consent) throws IOException {
        this.consent = consent.getIfAvailable();
        this.issuer = issuer.getIfAvailable();
        this.flows = flows;
        this.pages = pages;
        this.decision = decision;
        mobile = login.mobileForm();
        sokan = BrowserPages.template("sokan");
    }

    private static String reference(HttpServletRequest request) {
        var values = request.getParameterValues("flow");
        return values != null && values.length == 1 && values[0].length() == 36 ? values[0] : null;
    }

    @GetMapping("/restart")
    void restart(HttpServletRequest request, HttpServletResponse response) throws IOException {
        pages.render(request, response, """
                <h1>Device activation requires a fresh password</h1>
                <p>Sign out here, then restart activation in your mobile app.</p>
                <form method="post" action="{{root}}/logout">
                <input type="hidden" name="_csrf" value="{{csrf}}">
                <button type="submit">Sign out</button></form>
                """);
    }

    @GetMapping("/login")
    void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var reference = reference(request);
        var flow = flows.interaction(request.getSession(false), reference, false);
        if (flow == null || !decision.current(flow)) {
            response.setStatus(409);
            return;
        }
        String form = BrowserPages.withClient(flow.sokan() ? sokan : flow.enrolling()
                ? BrowserPages.template("login").replace("{{error}}", "") : mobile, flow.clientId());
        pages.render(request, response, form.replace("{{flow}}", reference));
    }

    @PostMapping("/cancel")
    void cancel(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (flows.interaction(request.getSession(false), reference(request), true) == null) {
            response.setStatus(409);
            return;
        }
        pages.render(request, response, "<h1>Request canceled</h1><p>Return to your application to start again.</p>");
    }

    @GetMapping("/result")
    void result(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException {
        var proof = (BrowserPrincipal) authentication.getPrincipal();
        var flow = flows.consume(request.getSession(false), reference(request), proof.attemptId());
        if (flow == null) {
            response.setStatus(409);
            return;
        }
        boolean allowed = (!flow.enrolling() || (!flow.reused() && proof instanceof com.khesam.authentication.api.PasswordPrincipal))
                && decision.permits(flow, authentication);
        if (allowed && issuer != null) {
            var start = consent == null ? new ConsentService.Start(null, issuer.issue(flow, authentication))
                    : consent.begin(flow, authentication);
            if (start.prompt() != null) {
                flows.present(request.getSession(false), start.prompt());
                pages.render(request, response, ConsentController.page(start.prompt(), proof), java.net.URI.create(flow.redirect()));
                return;
            }
            var location = start.location();
            response.setStatus(303);
            response.setHeader("Location", location);
            return;
        }
        if (!allowed) response.setStatus(403);
        String title = allowed ? "Delegation checks passed" : "Delegation denied";
        pages.render(request, response, "<h1>" + title + "</h1><p>Client " + HtmlUtils.htmlEscape(flow.clientId())
                + "</p><p>Authorization lab only. No code or token was issued.</p>");
    }

    @ExceptionHandler(ConsentStore.Stale.class)
    void stale(HttpServletResponse response) { response.setStatus(409); }

    @ExceptionHandler(RuntimeException.class)
    void unavailable(HttpServletResponse response) { response.setStatus(503); }
}
