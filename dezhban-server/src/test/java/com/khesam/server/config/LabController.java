package com.khesam.server.config;

import org.springframework.boot.test.context.TestComponent;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@TestComponent
@RestController
class LabController {

    @GetMapping("/lab/context")
    String context() {
        // MVC's Principal argument can be null for anonymous callers. Inspect
        // the holder directly to see Spring Security's anonymous token.
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth.getClass().getSimpleName() + "/" + auth.getName() + "/" + auth.isAuthenticated();
    }

    @GetMapping("/lab/token")
    String token(CsrfToken token) {
        return token.getToken();
    }

    @GetMapping("/lab/sign-in")
    String signIn() {
        return "Sign-in destination only";
    }

    @GetMapping({"/lab/private", "/lab/api/notes"})
    String read() {
        return "Read reached MVC";
    }

    @PostMapping("/lab/write")
    String write() {
        return "Write reached MVC";
    }
}
