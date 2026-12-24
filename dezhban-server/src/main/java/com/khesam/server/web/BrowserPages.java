package com.khesam.server.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
final class BrowserPages {
    private final String page;

    BrowserPages() throws IOException { page = template("page"); }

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
        var csrf = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String scripts = content.contains("{{nonce}}") ? "; script-src 'nonce-" + nonce + "'; connect-src 'self'" : "";
        response.setContentType("text/html;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'nonce-" + nonce
                + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" + scripts);
        response.getWriter().write(page.replace("{{content}}", content).replace("{{nonce}}", nonce)
                .replace("{{root}}", HtmlUtils.htmlEscape(request.getContextPath()))
                .replace("{{csrf}}", content.contains("{{csrf}}") ? HtmlUtils.htmlEscape(csrf.getToken()) : ""));
    }
}
