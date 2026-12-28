package com.khesam.server.web;

import com.khesam.server.security.authorization.ConsentService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
final class BrowserPages {
    private final String page;
    private final boolean consent;

    BrowserPages(Environment environment) throws IOException {
        page = template("page");
        consent = environment.matchesProfiles(ConsentService.PROFILE);
    }

    String account() throws IOException {
        return template("account") + (consent ? """
                <p><a href="{{root}}/authorization/consents">Manage connected clients</a></p>
                """ : "");
    }

    static String template(String name) throws IOException {
        return new ClassPathResource("browser/" + name + ".html").getContentAsString(StandardCharsets.UTF_8);
    }

    static String withClient(String form, String clientId) {
        return "<p data-authorization>Authorization request · " + HtmlUtils.htmlEscape(clientId) + "</p>" + form + """
                <form method="post" action="{{root}}/authorization/cancel">
                <input type="hidden" name="_csrf" value="{{csrf}}">
                <input type="hidden" name="flow" value="{{flow}}">
                <button type="submit">Cancel request</button>
                </form>
                """;
    }

    void render(HttpServletRequest request, HttpServletResponse response, String content) throws IOException {
        render(request, response, content, null);
    }

    void render(HttpServletRequest request, HttpServletResponse response, String content, URI callback) throws IOException {
        // Some browsers apply form-action to the 303 destination too. Authorize only the
        // origin of this validated HTTPS callback, never the incoming query or client label.
        String destination = "";
        if (callback != null) {
            if (!"https".equals(callback.getScheme()) || callback.getHost() == null || callback.getUserInfo() != null)
                throw new IllegalArgumentException();
            destination = " https://" + callback.getHost() + (callback.getPort() < 0 ? "" : ":" + callback.getPort());
        }
        var csrf = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String scripts = content.contains("{{nonce}}") ? "; script-src 'nonce-" + nonce + "'; connect-src 'self'" : "";
        response.setContentType("text/html;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'nonce-" + nonce
                + "'; form-action 'self'" + destination + "; base-uri 'none'; frame-ancestors 'none'" + scripts);
        response.getWriter().write(page.replace("{{content}}", content).replace("{{nonce}}", nonce)
                .replace("{{root}}", HtmlUtils.htmlEscape(request.getContextPath()))
                .replace("{{csrf}}", content.contains("{{csrf}}") ? HtmlUtils.htmlEscape(csrf.getToken()) : ""));
    }
}
