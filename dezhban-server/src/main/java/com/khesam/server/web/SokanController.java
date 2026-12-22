package com.khesam.server.web;

import com.khesam.authentication.api.HardwareTokens;
import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;

@Controller
@Profile("hardware & !migrate & !hardware-provision")
@RequestMapping("/sokan")
final class SokanController {
    private final LoginFlowStore flows;
    private final HardwareTokens hardware;
    private final BrowserPages pages;
    private final String form;
    private final String account;

    SokanController(LoginFlowStore flows, HardwareTokens hardware, BrowserPages pages) throws IOException {
        this.flows = flows;
        this.hardware = hardware;
        this.pages = pages;
        form = BrowserPages.template("sokan");
        account = BrowserPages.template("account").replace("You’re signed in", "Sokan hardware sign-in verified");
    }

    @GetMapping("/login")
    void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var flow = flows.start(request.getSession(false), true);
        if (flow == null) response.setStatus(429);
        else pages.render(request, response, form.replace("{{flow}}", flow));
    }

    @PostMapping("/challenge")
    ResponseEntity<HardwareTokens.Challenge> challenge(HttpServletRequest request) {
        var values = request.getParameterValues("flow");
        if (values == null || values.length != 1) return ResponseEntity.badRequest().build();
        var correlation = flows.correlation(request.getSession(false), values[0], true);
        if (correlation == null) return ResponseEntity.status(409).build();
        try {
            return ResponseEntity.ok(hardware.issue(correlation, LoginFlowStore.binding(request)));
        } catch (RuntimeException unavailable) {
            return ResponseEntity.status(503).build();
        }
    }

    @GetMapping("/account")
    void account(HttpServletRequest request, HttpServletResponse response) throws IOException {
        pages.render(request, response, account);
    }
}
