package com.khesam.authentication.application;

import com.khesam.authentication.api.AuthenticatorMethod;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.data.entity.HardwareCredential;
import com.khesam.authentication.data.repository.HardwareStore;
import com.khesam.authentication.security.hardware.*;
import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.Accounts;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.function.Function;

@Service
@Profile("hardware-provision & !hardware & !migrate")
public class HardwareProvisioner {
    private final Accounts accounts;
    private final AuthenticatorService registry;
    private final HardwareStore store;
    private final HardwarePolicy policy;
    private final HardwareTrust trust;
    private final Clock clock;
    private final TransactionTemplate tx;

    HardwareProvisioner(Accounts accounts, AuthenticatorService registry, HardwareStore store, HardwarePolicy policy,
                        HardwareTrust trust, Clock clock, PlatformTransactionManager manager) {
        this.accounts = accounts;
        this.registry = registry;
        this.store = store;
        this.policy = policy;
        this.trust = trust;
        this.clock = clock;
        this.tx = new TransactionTemplate(manager);
    }

    /** The trusted operator verifies the assignment independently. A public certificate alone cannot enroll. */
    public long bind(UUID subject, String operator, byte[] certificate, Function<Challenge, String> sign) {
        if (!operator.matches("[A-Za-z0-9._@-]{1,100}")) throw new IllegalArgumentException("Invalid operator");
        var account = accounts.findBySubject(subject).orElseThrow();
        if (account.type() != AccountType.SOKAN_USER) throw new IllegalArgumentException("Sokan account required");
        var der = certificate.clone();
        var leaf = trust.inspect(der);
        // Keep the one-shot challenge in this offline invocation. It cannot be submitted at the login endpoint.
        var request = policy.enrollment(subject, clock.instant().plusSeconds(120));
        var answer = new Submission(request.id(), request.format().name(), HardwarePolicy.encode(leaf.fingerprint()),
                sign.apply(request));
        HardwareSignatures.verify(request, answer, leaf.certificate());
        var deadline = trust.requireStatus(leaf);
        return tx.execute(status -> {
            var owner = accounts.lockForDecision(account.id());
            var now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            if (!owner.equals(account) || !now.isBefore(request.expiresAt()) || !now.isBefore(deadline)
                    || !now.isBefore(leaf.expires())) throw new IllegalStateException("Stale enrollment");
            return registry.register(owner.id(), AuthenticatorMethod.HARDWARE_TOKEN, row -> {
                store.bind(new HardwareCredential(row.id(), now, operator, der, leaf.fingerprint(), leaf.keyFingerprint(),
                        leaf.certificate().getNotBefore().toInstant(), leaf.certificate().getNotAfter().toInstant(),
                        policy.profile()));
                return true;
            }).id();
        });
    }
}
