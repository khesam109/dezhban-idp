package com.khesam.server.application;

import com.khesam.access.api.RoleChanges;
import com.khesam.access.api.RoleChanges.*;
import com.khesam.identity.api.*;
import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.access.api.AccountChanges.Outcome;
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

public class RoleDelegation {
    private final Accounts accounts;
    private final RoleChanges changes;
    private final TokenActivity activity;
    private final TransactionTemplate tx;

    public RoleDelegation(Accounts accounts, RoleChanges changes, TokenActivity activity,
                          PlatformTransactionManager transactions) {
        this.accounts = accounts;
        this.changes = changes;
        this.activity = activity;
        tx = new TransactionTemplate(transactions);
        // A conflicting insert must roll back the entire account change before the winner is read.
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @PreAuthorize("hasAuthority('SCOPE_" + RoleChanges.SCOPE + "')")
    public Receipt execute(Command command) {
        // Never allow a caller to pass another operator as a service argument.
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal)
                || !(principal.getAttribute("control") instanceof HardwareEvidence proof))
            throw new AccessDeniedException("Missing operator evidence");
        var row = proof.row();
        if (!row.scopes().equals(Set.of(RoleChanges.SCOPE)))
            throw new AccessDeniedException("Wrong administrative scope");
        var actor = new Actor(row.proof().subject(), row.proof().authenticatedAt(), row.registration(),
                row.client(), row.revision(), row.grant(), row.token().jti());
        try {
            return tx.execute(status -> decide(actor, proof, command));
        } catch (DuplicateKeyException duplicate) {
            // Different target rows can race under one retry key. Only an actual matching key
            // explains this collision. An unrelated integrity failure must still fail closed.
            return tx.execute(status -> {
                if (!allowed(proof)) return refused(DENIED);
                return replay(changes.find(actor, command.id()).orElseThrow(() -> duplicate), command);
            });
        }
    }

    private Receipt decide(Actor actor, HardwareEvidence proof, Command command) {
        var prior = changes.find(actor, command.id());
        if (prior.isPresent())
            return allowed(proof) ? replay(prior.get(), command) : refused(DENIED);

        var target = accounts.lockMobile(command.target()).orElse(null);
        // A waiter can now see a committed receipt and a new target version. A retry wins
        // over a stale-version conflict, but only while this operator is still authorized.
        prior = changes.find(actor, command.id());
        if (prior.isPresent()) return allowed(proof) ? replay(prior.get(), command) : refused(DENIED);

        Mutation mutation;
        AccountView updated = null;
        if (!allowed(proof)) mutation = refusal(DENIED);
        else if (target == null) mutation = refusal(NOT_FOUND);
        else if (!target.enabled() || target.version() != command.expectedVersion() || target.version() == Long.MAX_VALUE)
            mutation = refusal(CONFLICT);
        else {
            mutation = changes.apply(actor, command);
            if (mutation.outcome() == APPLIED) {
                // Both directions invalidate old sessions and grants. Regranting a role
                // must never reactivate a previously ineligible JWT or refresh family.
                updated = accounts.invalidateEvidence(target.id(), target.version());
                if (updated.version() != target.version() + 1 || updated.notBefore() == null
                        || (target.notBefore() != null && !updated.notBefore().isAfter(target.notBefore())))
                    throw new IllegalStateException("Role change requires a later evidence cutoff");
            }
        }
        var result = new Receipt(UUID.randomUUID(), mutation.outcome(),
                updated == null ? null : updated.version(), mutation.assignment());
        changes.record(actor, command, result, updated == null ? null : updated.notBefore(), mutation);
        // Oracle may have waited on a policy row or the retry index since the last
        // check. Throwing here rolls back the assignment, account and receipt together.
        if (mutation.outcome() != DENIED && !allowed(proof))
            throw new AccessDeniedException("Role authority expired");
        return result;
    }

    private static Mutation refusal(Outcome outcome) {
        return new Mutation(outcome, null, null, null);
    }

    private static Receipt refused(Outcome outcome) {
        return new Receipt(null, outcome, null, null);
    }

    private boolean allowed(HardwareEvidence proof) {
        return activity.currentHardware(proof, RoleChanges.PERMISSION);
    }

    private Receipt replay(Recorded previous, Command command) {
        return previous.command().equals(command) ? previous.receipt() : refused(CONFLICT);
    }
}
