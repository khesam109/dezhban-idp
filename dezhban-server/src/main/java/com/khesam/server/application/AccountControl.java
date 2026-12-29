package com.khesam.server.application;

import com.khesam.access.api.AccountChanges;
import com.khesam.access.api.AccountChanges.*;
import com.khesam.identity.api.*;
import com.khesam.server.security.admin.ControlIntrospector;
import com.khesam.server.security.authorization.TokenActivity;
import com.khesam.server.security.authorization.TokenActivity.HardwareEvidence;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.transaction.*;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.*;

import static com.khesam.access.api.AccountChanges.Outcome.*;

public class AccountControl {
    private final Accounts accounts;
    private final AccountChanges changes;
    private final TokenActivity activity;
    private final TransactionTemplate tx;

    public AccountControl(Accounts accounts, AccountChanges changes, TokenActivity activity,
                          PlatformTransactionManager transactions) {
        this.accounts = accounts;
        this.changes = changes;
        this.activity = activity;
        tx = new TransactionTemplate(transactions);
        // A conflicting insert must roll back the entire account change before the winner is read.
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @PreAuthorize("hasAuthority('" + ControlIntrospector.AUTHORITY + "')")
    public Receipt execute(Command command) {
        // Never allow a caller to pass another operator as a service argument.
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal)
                || !(principal.getAttribute("control") instanceof HardwareEvidence proof))
            throw new AccessDeniedException("Missing operator evidence");
        var row = proof.row();
        var actor = new Actor(row.proof().subject(), row.proof().authenticatedAt(), row.registration(),
                row.client(), row.revision(), row.grant(), row.token().jti());
        try {
            return tx.execute(status -> decide(actor, proof, command));
        } catch (DuplicateKeyException duplicate) {
            // Different target rows can race under one retry key. Only an actual matching key
            // explains this collision. An unrelated integrity failure must still fail closed.
            return tx.execute(status -> {
                if (!allowed(proof)) return new Receipt(null, DENIED, null);
                return replay(changes.find(actor, command.id()).orElseThrow(() -> duplicate), command);
            });
        }
    }

    private Receipt decide(Actor actor, HardwareEvidence proof, Command command) {
        var prior = changes.find(actor, command.id());
        if (prior.isPresent())
            return allowed(proof) ? replay(prior.get(), command) : new Receipt(null, DENIED, null);

        var target = accounts.lockMobile(command.target()).orElse(null);
        // A waiter can now see a committed receipt and a new target version. A retry wins
        // over a stale-version conflict, but only while this operator is still authorized.
        prior = changes.find(actor, command.id());
        boolean allowed = allowed(proof);
        if (prior.isPresent()) return allowed ? replay(prior.get(), command) : new Receipt(null, DENIED, null);
        if (!allowed) return record(actor, command, DENIED, null);
        if (target == null) return record(actor, command, NOT_FOUND, null);
        if (target.version() != command.expectedVersion() || target.version() == Long.MAX_VALUE)
            return record(actor, command, CONFLICT, null);

        AccountView updated = null;
        if (command.action() == Action.SUSPEND && target.enabled()) {
            updated = accounts.suspend(target.id(), target.version());
        } else if (command.action() == Action.RESTORE && !target.enabled()
                && changes.suspended(target.subject(), target.version(), target.notBefore())) {
            // Disabled alone also describes an unfinished registration.
            updated = accounts.restoreMobile(target.id(), target.version()).orElse(null);
        }
        return record(actor, command, updated == null ? CONFLICT : APPLIED, updated);
    }

    private boolean allowed(HardwareEvidence proof) {
        return activity.currentHardware(proof, AccountChanges.PERMISSION);
    }

    private Receipt replay(Recorded previous, Command command) {
        return previous.command().equals(command) ? previous.receipt() : new Receipt(null, CONFLICT, null);
    }

    private Receipt record(Actor actor, Command command, Outcome outcome, AccountView updated) {
        var result = new Receipt(UUID.randomUUID(), outcome, updated == null ? null : updated.version());
        changes.record(actor, command, result, updated == null ? null : updated.notBefore());
        return result;
    }
}
