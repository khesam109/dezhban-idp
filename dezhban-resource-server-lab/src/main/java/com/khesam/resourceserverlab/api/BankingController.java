package com.khesam.resourceserverlab.api;

import com.khesam.resourceserverlab.application.BankingService;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.UUID;

@RestController
@RequestMapping("/api")
public class BankingController {
    private final BankingService banking;

    public BankingController(BankingService banking) { this.banking = banking; }

    // The validated subject is the only identity input. Never serialize the Authentication itself.
    @GetMapping("/accounts")
    public BankingService.Accounts accounts(Principal principal) {
        return banking.accounts(UUID.fromString(principal.getName()));
    }

    @GetMapping("/transactions")
    public BankingService.Transactions transactions(Principal principal) {
        return banking.transactions(UUID.fromString(principal.getName()));
    }

    @PostMapping("/transfers")
    public BankingService.Preview transfers(Principal principal) {
        return banking.preview(UUID.fromString(principal.getName()));
    }
}
