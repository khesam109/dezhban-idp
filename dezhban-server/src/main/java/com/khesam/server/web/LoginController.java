package com.khesam.server.web;

import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

@Controller
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class LoginController {
    private final LoginFlowStore flows;
    private final String page;
    private final String form;
    private final String account;

    public LoginController(LoginFlowStore flows) throws IOException {
        this.flows = flows;
        page = template("page");
        form = template("login");
        account = template("account");
    }

    private static String template(String name) throws IOException {
        return new ClassPathResource("browser/" + name + ".html").getContentAsString(StandardCharsets.UTF_8);
    }

    @GetMapping("/login")
    public void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var reference = flows.start(request.getSession(false));
        if (reference == null) {
            response.setStatus(429);
            return;
        }
        render(request, response, form.replace("{{error}}", "").replace("{{flow}}", reference));
    }

    public void retry(HttpServletRequest request, HttpServletResponse response, String reference) throws IOException {
        // Only the previously claimed server-generated UUID is reused. Never echo a submitted identifier.
        render(request, response, form.replace("{{flow}}", reference).replace("{{error}}",
                "<p role=\"alert\">Sign-in failed. Check your details or try again later.</p>"));
    }

    @GetMapping("/account")
    public void account(HttpServletRequest request, HttpServletResponse response) throws IOException {
        render(request, response, account);
    }

    private void render(HttpServletRequest request, HttpServletResponse response, String content) throws IOException {
        var csrf = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        response.setContentType("text/html;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'nonce-" + nonce
                + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
        response.getWriter().write(page.replace("{{nonce}}", nonce).replace("{{content}}", content)
                .replace("{{root}}", HtmlUtils.htmlEscape(request.getContextPath()))
                .replace("{{csrf}}", HtmlUtils.htmlEscape(csrf.getToken())));
    }
}
