package com.khesam.server.application;

import com.khesam.access.api.AccountChanges.Outcome;
import com.khesam.access.api.RoleChanges;
import com.khesam.access.api.RoleChanges.*;
import com.khesam.grants.api.GrantStore.*;
import com.khesam.grants.api.TokenLifecycle.Issued;
import com.khesam.identity.api.*;
import com.khesam.server.security.authorization.TokenActivity;
import com.khesam.server.security.authorization.TokenActivity.HardwareEvidence;
import org.junit.jupiter.api.*;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.transaction.*;
import org.springframework.transaction.support.SimpleTransactionStatus;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class RoleDelegationTest {
    private final Accounts accounts = mock(Accounts.class);
    private final RoleChanges changes = mock(RoleChanges.class);
    private final TokenActivity activity = mock(TokenActivity.class);
    private final PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
    private final RoleDelegation service = new RoleDelegation(accounts, changes, activity, transactions);
    private final Instant now = Instant.parse("2026-03-03T09:05:00Z");
    private final UUID target = UUID.randomUUID();
    private final Command command = new Command(UUID.randomUUID(), target, 4, "BASIC",
            Action.GRANT, Reason.ACCESS_APPROVED, null);

    @BeforeEach void setup() {
        var proof = new Proof(UUID.randomUUID(), 1, 2, "HARDWARE_TOKEN", UUID.randomUUID(),
                UUID.randomUUID(), now, true);
        var access = new Access(UUID.randomUUID(), "key", now, now.plusSeconds(300));
        var issued = new Issued(UUID.randomUUID(), UUID.randomUUID(), "roles", 1, "urn:dezhban:admin",
                Set.of(RoleChanges.SCOPE), proof, null, "https://panel.example/cb", access, true, true, null);
        var evidence = new HardwareEvidence(issued, now.plusSeconds(60));
        var principal = new DefaultOAuth2AuthenticatedPrincipal(proof.subject().toString(),
                Map.of("control", evidence), List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        when(transactions.getTransaction(any())).thenAnswer(_ -> new SimpleTransactionStatus());
        when(activity.currentHardware(evidence, RoleChanges.PERMISSION)).thenReturn(true);
        when(accounts.lockMobile(target)).thenReturn(Optional.of(account(4, now)));
        when(changes.apply(any(), eq(command))).thenReturn(new Mutation(Outcome.APPLIED, 701L, 0L, Mode.MANAGE));
        when(accounts.invalidateEvidence(42, 4)).thenReturn(account(5, now.plusNanos(1000)));
    }

    private AccountView account(long version, Instant cutoff) {
        return new AccountView(42, target, AccountType.MOBILE_USER, true, cutoff, version);
    }

    @AfterEach void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test void noCommitWhenClockCannotAdvanceCutoff() {
        when(accounts.invalidateEvidence(42, 4)).thenReturn(account(5, now));
        assertThatThrownBy(() -> service.execute(command)).isInstanceOf(IllegalStateException.class);
        verify(transactions).rollback(any());
        verify(transactions, never()).commit(any());
    }

    @Test void authorityLostDuringOracleWaitRollsBackEvenAfterReceiptWrite() {
        when(activity.currentHardware(any(), eq(RoleChanges.PERMISSION))).thenReturn(true, false);
        assertThatThrownBy(() -> service.execute(command)).isInstanceOf(AccessDeniedException.class);
        verify(changes).record(any(), eq(command), any(), any(), any());
        verify(transactions).rollback(any());
    }

    @Test void crossTargetRetryRollsBackBeforeReadingTheWinner() {
        var other = new Command(command.id(), UUID.randomUUID(), 4, "BASIC", Action.GRANT, Reason.ACCESS_APPROVED, null);
        var winner = new Recorded(other, new Receipt(UUID.randomUUID(), Outcome.APPLIED, 5L, 702L));
        when(changes.find(any(), eq(command.id()))).thenReturn(Optional.empty()).thenReturn(Optional.empty())
                .thenReturn(Optional.of(winner));
        doThrow(new DuplicateKeyException("retry")).when(changes).record(any(), any(), any(), any(), any());
        assertThat(service.execute(command).outcome()).isEqualTo(Outcome.CONFLICT);
        var order = inOrder(transactions, changes);
        order.verify(transactions).rollback(any());
        order.verify(transactions).getTransaction(any());
        order.verify(changes).find(any(), eq(command.id()));
        order.verify(transactions).commit(any());
    }
}
