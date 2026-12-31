package com.khesam.server.application;

import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.clients.api.ClientReviews;
import com.khesam.clients.api.ClientReviews.*;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.transaction.*;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.*;
import java.util.function.Function;

@PreAuthorize("hasAuthority('SCOPE_" + ClientReviews.SCOPE + "')")
public class ClientAdministration {
    private final ClientReviews reviews;
    private final Boundary boundary;
    private final TokenActivity activity;
    private final TransactionTemplate tx;

    public ClientAdministration(ClientReviews reviews, Boundary boundary, TokenActivity activity,
                                PlatformTransactionManager transactions) {
        this.reviews = reviews;
        this.boundary = boundary;
        this.activity = activity;
        tx = new TransactionTemplate(transactions);
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public Snapshot lookup(UUID id) { return authorized(actor -> reviews.lookup(boundary, id)); }
    public Ticket status(UUID id) { return authorized(actor -> reviews.status(actor, id)); }

    public Ticket submit(Command command) {
        try {
            return authorized(actor -> reviews.submit(boundary, actor, command));
        } catch (DuplicateKeyException duplicate) {
            // Read the winner only after rolling back every collection insert.
            return authorized(actor -> reviews.retry(actor, command).orElseThrow(() -> duplicate));
        }
    }

    private <T> T authorized(Function<Actor, T> operation) {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal)
                || !(principal.getAttribute("control") instanceof TokenActivity.HardwareEvidence proof))
            throw new AccessDeniedException("Missing operator proof");
        var row = proof.row();
        if (!row.scopes().equals(Set.of(ClientReviews.SCOPE)) || !boundary.manager().equals(row.client()))
            throw new AccessDeniedException("Unexpected management client");
        var actor = new Actor(row.proof().subject(), row.proof().authenticatedAt(), row.registration(),
                row.client(), row.revision(), row.grant(), row.token().jti());
        return tx.execute(status -> {
            if (!activity.currentHardware(proof, ClientReviews.PERMISSION)) throw new AccessDeniedException("Denied");
            T result = operation.apply(actor);
            if (!activity.currentHardware(proof, ClientReviews.PERMISSION)) throw new AccessDeniedException("Expired");
            return result;
        });
    }
}
