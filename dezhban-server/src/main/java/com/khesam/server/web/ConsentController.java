package com.khesam.server.web;

import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.clients.security.RenewalPilot;
import com.khesam.grants.api.ConsentStore.Stale;
import com.khesam.server.security.authorization.ConsentService;
import com.khesam.server.security.browser.LoginFlowStore;
import com.khesam.server.security.browser.LoginFlowStore.Prompt;
import jakarta.servlet.http.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.net.URI;
import java.util.*;

@Controller
@Profile(ConsentService.PROFILE)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@RequestMapping("/authorization")
final class ConsentController {
    private final BrowserPages pages;
    private final LoginFlowStore flows;
    private final ConsentService service;
    private final String origin;

    ConsentController(BrowserPages pages, LoginFlowStore flows, ConsentService service, AuthorizationServerSettings settings) {
        this.pages = pages;
        this.flows = flows;
        this.service = service;
        var issuer = URI.create(settings.getIssuer());
        this.origin = "https://" + issuer.getHost().toLowerCase(Locale.ROOT)
                + (issuer.getPort() < 0 || issuer.getPort() == 443 ? "" : ":" + issuer.getPort());
    }

    private static String text(String value) {
        // Dynamic text must also survive BrowserPages' subsequent placeholder expansion.
        return HtmlUtils.htmlEscape(value).replace("{", "&#123;").replace("}", "&#125;");
    }

    private static String form(String path, String reference) {
        return """
                <form method="post" action="{{root}}/authorization/%s">
                <input type="hidden" name="_csrf" value="{{csrf}}">
                <input type="hidden" name="flow" value="%s">
                """.formatted(path, reference);
    }

    static String page(Prompt prompt, BrowserPrincipal proof) {
        var flow = prompt.flow();
        var terms = prompt.request().terms();
        StringBuilder html = new StringBuilder("""
                <h1>Review access for %s</h1>
                <p>Client <bdi>%s</bdi> · API <bdi>%s</bdi></p>
                <p>Return to <bdi>%s</bdi></p>
                <p>%s account ending in %s</p>
                <p>Choose what this client may access. Denying stops automatic approval of future requests.
                Existing grants continue until expiry or disconnection.</p>
                <a href="{{root}}/authorization/consents">Manage connected clients</a>
                """.formatted(text(terms.name()), text(flow.clientId()), text(terms.audience()),
                text(URI.create(flow.redirect()).getRawAuthority()), flow.sokan() ? "Sokan" : "Mobile",
                proof.subject().toString().substring(28)));
        if (RenewalPilot.NOTICE.equals(terms.notice())) {
            var deadline = proof.authenticatedAt().plusSeconds(RenewalPilot.LIMITS.absoluteSeconds());
            html.append("""
                    <p>This backend can renew access in the background after you close the browser.
                    Renewal stops after 15 minutes without renewal or one hour after hardware sign-in,
                    whichever comes first. The latest possible end is %s UTC.
                    A token already issued can work for up to five minutes within that limit.
                    To end access early, disconnect this client under Manage connected clients.</p>
                    """.formatted(deadline.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)));
        }
        html.append(form("consent", prompt.reference()));
        new TreeMap<>(terms.requested()).forEach((code, item) -> html.append("""
                <label><input type="checkbox" name="scope" value="%s"> %s<br><small>%s</small></label>
                """.formatted(text(code), text(code), text(item.description()))));
        if (prompt.remember()) html.append("""
                <label><input type="checkbox" name="remember" value="yes"> Remember selected access for up to 30 days</label>
                """);
        return html.append("""
                <button name="decision" value="allow">Allow selected access</button>
                <button name="decision" value="deny">Deny</button></form>
                """).toString();
    }

    private boolean valid(HttpServletRequest request, Set<String> allowed) {
        var origins = Collections.list(request.getHeaders("Origin"));
        var fields = request.getParameterMap();
        String site = request.getHeader("Sec-Fetch-Site");
        return (site == null || site.equals("same-origin")) && (origins.isEmpty() || origins.equals(List.of(origin)))
                && fields.containsKey("_csrf") && fields.containsKey("flow")
                && fields.entrySet().stream().allMatch(e -> allowed.contains(e.getKey())
                    && (e.getKey().equals("scope") ? e.getValue().length <= 32 : e.getValue().length == 1));
    }

    @PostMapping("/consent")
    void decide(HttpServletRequest request, HttpServletResponse response, Authentication auth) {
        if (!valid(request, Set.of("_csrf", "flow", "decision", "scope", "remember"))) {
            response.setStatus(400);
            return;
        }
        var proof = (BrowserPrincipal) auth.getPrincipal();
        var prompt = flows.takePrompt(request.getSession(false), proof, request.getParameter("flow"));
        var action = request.getParameter("decision");
        var remember = request.getParameter("remember");
        var values = request.getParameterMap().getOrDefault("scope", new String[0]);
        var selected = Set.copyOf(Arrays.asList(values));
        boolean allow = "allow".equals(action);
        if ((!allow && !"deny".equals(action)) || (allow && selected.isEmpty()) || selected.size() != values.length
                || !prompt.flow().scopes().containsAll(selected)
                || (remember != null && (!prompt.remember() || !"yes".equals(remember)))) {
            response.setStatus(400);
            return;
        }
        // Browsers include checked boxes even when the user presses Deny. Denial always records zero selections.
        var location = service.decide(prompt, auth, allow, selected, remember != null);
        response.setStatus(303);
        response.setHeader("Location", location);
    }

    @GetMapping("/consents")
    void connections(HttpServletRequest request, HttpServletResponse response, Authentication auth) throws IOException {
        if (request.getQueryString() != null) {
            response.setStatus(400);
            return;
        }
        var proof = (BrowserPrincipal) auth.getPrincipal();
        var html = new StringBuilder("""
                <h1>Connected clients</h1>
                <p>Disconnect ends all consent-based grants and remembered access for that client.
                Devices, exempt grants and your browser session are unaffected.</p>
                """);
        var rows = service.connections(proof);
        if (rows.isEmpty()) html.append("<p>No consent history.</p>");
        for (var item : rows) {
            var row = item.row();
            html.append("<h2>").append(text(row.latest().terms().name())).append("</h2><p>")
                    .append(text(item.clientId())).append(" · ").append(text(row.latest().terms().audience())).append("</p>")
                    .append("<p>Remembered access · ").append(list(item.remembered()));
            if (!item.remembered().isEmpty()) html.append(" until ").append(row.latest().rememberUntil());
            html.append("</p><p>Unexpired grants · ").append(list(row.outstanding())).append("</p>");
            if (row.renewalUntil() != null)
                html.append("<p>Latest renewal deadline · ").append(row.renewalUntil()).append("</p>");
            if (row.latest().connected()) {
                html.append(form("disconnect", flows.disconnectForm(request.getSession(false), proof, row)))
                        .append("<button>Disconnect this client</button></form>");
            }
        }
        pages.render(request, response, html.toString());
    }

    private static String list(Set<String> scopes) {
        return scopes.isEmpty() ? "none" : text(String.join(", ", new TreeSet<>(scopes)));
    }

    @PostMapping("/disconnect")
    void disconnect(HttpServletRequest request, HttpServletResponse response, Authentication auth) {
        if (!valid(request, Set.of("_csrf", "flow"))) {
            response.setStatus(400);
            return;
        }
        var proof = (BrowserPrincipal) auth.getPrincipal();
        var selection = flows.takeDisconnect(request.getSession(false), proof, request.getParameter("flow"));
        service.disconnect(selection.pair(), proof, selection.version());
        response.setStatus(303);
        response.setHeader("Location", "/authorization/consents");
    }

    @ExceptionHandler(Stale.class)
    void stale(HttpServletResponse response) { response.setStatus(409); }

    @ExceptionHandler(RuntimeException.class)
    void unavailable(HttpServletResponse response) { response.setStatus(503); }
}
