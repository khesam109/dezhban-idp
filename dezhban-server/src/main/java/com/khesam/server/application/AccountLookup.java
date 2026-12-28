package com.khesam.server.application;

import com.khesam.access.api.MobileAccountReads;
import com.khesam.access.api.MobileAccountReads.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
public class AccountLookup {
    private final MobileAccountReads reads;

    public AccountLookup(MobileAccountReads reads) { this.reads = reads; }

    @Transactional
    public Decision decide(UUID requestId, Operator operator, UUID target) {
        // Even denials must commit. Let the controller map the decision to HTTP only
        // after the transaction interceptor has successfully committed the insert.
        var decision = reads.lookup(operator, target);
        reads.record(requestId, operator, target, decision.outcome());
        return decision;
    }
}
