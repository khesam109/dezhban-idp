package com.khesam.importer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.*;

class SnapshotTest {
    @TempDir Path temp;
    private final Fixture input = new Fixture();

    @Test void inventoryNeedsNoDatabaseAndOnlyReportsAllowlistedMetadata() throws Exception {
        input.add("alpha", "0012345678");
        input.add("beta", "0012345679");
        input.proof(1).remove("mobileVerifiedAt");
        var saved = input.save(temp);
        assertThat(ImportJob.check(saved.path(), saved.pin())).isEqualTo(
                "SOURCE_CHECK rows=2 counts={MISSING_EVIDENCE=1, {kc-pbkdf2-sha512-v1}210000=1}");
    }

    @Test void rechecksFileBytesBeforeTheSecondPass() throws Exception {
        input.add("alpha", "0012345678");
        var snapshot = input.save(temp).read();
        assertThat(ImportJob.preflight(snapshot)).isEmpty();
        Files.writeString(temp.resolve("users.json"), "{}");
        assertThatThrownBy(() -> snapshot.visit((i, u, p) -> fail("changed input processed")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test void duplicateSourceIdStopsTheWholeSnapshot() throws Exception {
        input.add("alpha", "0012345678");
        input.add("alpha", "0012345679");
        var snapshot = input.save(temp).read();
        assertThatThrownBy(() -> ImportJob.preflight(snapshot)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test void rejectsUnapprovedManifestAndSwappedEvidence() throws Exception {
        input.add("alpha", "0012345678");
        input.proof(0).put("id", "beta");
        var saved = input.save(temp);
        assertThatThrownBy(() -> new Snapshot(saved.path(), "00".repeat(32), Fixture.FROZEN))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ImportJob.preflight(saved.read())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test void allCollidingIdentitiesAreDetectedBeforeProcessing() throws Exception {
        input.add("alpha", "0012345678");
        input.add("ALPHA", "0012345678");
        assertThat(ImportJob.preflight(input.save(temp).read())).containsExactly("0012345678");
    }
}
