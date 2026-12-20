package com.khesam.importer;

import com.khesam.authentication.application.ImportedPassword;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.Accounts;
import com.khesam.identity.api.IdentityException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeMap;

import static com.khesam.importer.RowPolicy.Reason.*;
import static com.khesam.importer.Snapshot.*;

@Service
public class ImportJob {
    private final ImportLedger ledger;
    private final Accounts accounts;
    private final ImportedPassword passwords;
    private final RowPolicy policy;
    private final TransactionTemplate writes;
    private final Clock clock;

    ImportJob(ImportLedger ledger, Accounts accounts, ImportedPassword passwords, RowPolicy policy,
              PlatformTransactionManager manager, Clock clock) {
        this.ledger = ledger;
        this.accounts = accounts;
        this.passwords = passwords;
        this.policy = policy;
        this.clock = clock;
        this.writes = new TransactionTemplate(manager);
        this.writes.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** Report only allowlisted profile metadata and fixed reason codes, never raw fields. */
    public static String check(Path file, String approvedDigest) throws IOException {
        var snapshot = new Snapshot(file, approvedDigest, Clock.systemUTC().instant());
        var conflicts = preflight(snapshot);
        var policy = new RowPolicy(new PasswordHashes());
        var counts = new TreeMap<String, Long>();
        snapshot.visit((position, user, proof) -> {
            var row = policy.inspect(user, proof, snapshot.manifest.frozenAt());
            String key;
            if (row.reason() != null) key = row.reason().name();
            else if (conflicts.contains(row.identity().nationalId())) key = IDENTITY_CONFLICT.name();
            else {
                // Only validated verifiers reach this branch. Omit salt and derived key.
                key = row.verifier().substring(0, row.verifier().indexOf('$'));
            }
            counts.merge(key, 1L, Long::sum);
        });
        return "SOURCE_CHECK rows=" + snapshot.manifest.rows() + " counts=" + counts;
    }

    public String run(Path file, String approvedDigest) throws IOException {
        var snapshot = new Snapshot(file, approvedDigest, clock.instant());
        var conflicts = preflight(snapshot);
        var batch = writes.execute(tx -> ledger.open(snapshot));
        if (!batch.open()) return "ALREADY_RECONCILED batch=" + batch.id();
        var source = snapshot.manifest;
        snapshot.visit((position, user, proof) -> {
            var row = policy.inspect(user, proof, source.frozenAt());
            try {
                writes.executeWithoutResult(tx -> process(batch.id(), position, source, row, conflicts, false));
            } catch (IdentityException failure) {
                if (failure.reason() != IdentityException.Reason.DUPLICATE_IDENTITY) throw failure;
                // The failed flush poisoned the first transaction. Recheck the item and mapping
                // after rollback, never retry an INSERT against a different person's account.
                writes.executeWithoutResult(tx -> process(batch.id(), position, source, row, conflicts, true));
            }
        });
        return writes.execute(tx -> ledger.finish(batch.id(), source.rows()));
    }

    static Set<String> preflight(Snapshot snapshot) throws IOException {
        var ids = new HashSet<String>();
        var nationalIds = new HashSet<String>();
        var conflicts = new HashSet<String>();
        snapshot.visit((position, user, proof) -> {
            String id = text(user, "id");
            if (validId(id, 255)) require(ids.add(id));
            // Current mobile usernames equal national IDs. Count all claimed mobile identities,
            // including restricted rows, so input order cannot choose a winner.
            String national = text(proof, "nationalId");
            if ("MOBILE_USER".equals(text(proof, "type")) && national != null
                    && national.matches("[0-9]{10}") && !nationalIds.add(national)) conflicts.add(national);
        });
        return conflicts;
    }

    private void process(long batch, long position, Snapshot.Manifest source, RowPolicy.Candidate row,
                         Set<String> conflicts, boolean duplicate) {
        require(position >= 1 && position <= source.rows());
        if (!ledger.pending(batch, position)) return;
        var reason = row.reason();
        if (reason == null) {
            var mapping = ledger.mapping(source, row);
            if (mapping.isPresent()) {
                if ("ALREADY_MAPPED".equals(mapping.get())) {
                    ledger.record(batch, position, row.id(), "ALREADY_MAPPED", null);
                    return;
                }
                reason = SOURCE_CONFLICT;
            } else if (duplicate || conflicts.contains(row.identity().nationalId())) {
                reason = IDENTITY_CONFLICT;
            }
        }
        if (reason != null) {
            ledger.record(batch, position, row.id(), reason.outcome(), reason);
            return;
        }
        // Both JPA services and the JDBC ledger participate in this one local transaction.
        // Never publish an activated user if writing its provenance or outcome fails.
        var account = accounts.provisionMobile(row.identity());
        passwords.bind(account.id(), row.verifier(), row.setAt());
        accounts.activate(account.id(), account.version());
        ledger.bind(batch, source, row.id(), account.id());
        ledger.record(batch, position, row.id(), "APPLIED", null);
    }
}
