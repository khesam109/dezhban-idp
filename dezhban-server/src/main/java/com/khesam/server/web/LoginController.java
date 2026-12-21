package com.khesam.server.web;

import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import java.io.IOException;

@Controller
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class LoginController {
    private final LoginFlowStore flows;
    private final BrowserPages pages;
    private final String form;
    private final String account;

    public LoginController(LoginFlowStore flows, BrowserPages pages) throws IOException {
        this.flows = flows;
        this.pages = pages;
        form = BrowserPages.template("login");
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

    public void retry(HttpServletRequest request, HttpServletResponse response, String reference) throws IOException {
        // Only the previously claimed server-generated UUID is reused. Never echo a submitted identifier.
        pages.render(request, response, form.replace("{{flow}}", reference).replace("{{error}}",
                "<p role=\"alert\">Sign-in failed. Check your details or try again later.</p>"));
    }

    @GetMapping("/account")
    public void account(HttpServletRequest request, HttpServletResponse response) throws IOException {
        pages.render(request, response, account);
    }

}
