package com.khesam.resourceserverlab.application;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.UUID;

@Service
public class BankingService {
    public record Accounts(UUID subject, List<String> accounts) {}
    public record Transactions(UUID subject, List<String> transactions) {}
    public record Preview(UUID subject, boolean preview, boolean executed) {}

    public Accounts accounts(UUID subject) {
        return new Accounts(subject, List.of("Demo checking", "Demo savings"));
    }

    public Transactions transactions(UUID subject) {
        return new Transactions(subject, List.of("Demo deposit"));
    }

    // Put the scope check on this public service boundary so other callers cannot bypass it.
    // Real payments would also require ownership checks, limits and transaction authorization.
    @PreAuthorize("hasAuthority('SCOPE_transfers.write')")
    public Preview preview(UUID subject) {
        return new Preview(subject, true, false);
    }
}
