package com.khesam.importer;

import com.khesam.authentication.security.encoding.PasswordHashes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.node.ObjectNode;

import static com.khesam.importer.RowPolicy.Reason.*;
import static org.assertj.core.api.Assertions.assertThat;

class RowPolicyTest {
    private static final PasswordHashes HASHES = new PasswordHashes();
    private final RowPolicy policy = new RowPolicy(HASHES);
    private final Fixture input = new Fixture();
    private ObjectNode current;

    @BeforeEach void setup() {
        input.add("user-1", "0012345678");
        current = (ObjectNode) input.user(0).path("credentials").get(0);
    }

    private RowPolicy.Candidate inspect() {
        return policy.inspect(input.user(0), input.proof(0), Fixture.FROZEN);
    }

    @Test void importsOnlyCurrentPasswordAndPreservesLeadingZeros() {
        input.user(0).withArray("credentials").addObject().put("type", "password-history");
        current.put("createdDate", Fixture.FROZEN.toEpochMilli());
        var row = inspect();
        assertThat(row.reason()).isNull();
        assertThat(row.identity().nationalId()).isEqualTo("0012345678");
        assertThat(row.setAt()).isEqualTo(Fixture.FROZEN);
        assertThat(row.toString()).isEqualTo("Candidate[redacted]");
        assertThat(HASHES.matches(Fixture.PASSWORD, row.verifier())).isTrue();
        assertThat(HASHES.upgradeRequired(row.verifier())).isTrue();
    }

    @Test void acceptsConfiguredSha256WithItsOwnDerivedKeyLength() {
        current.put("credentialData", """
                {"algorithm":"pbkdf2-sha256","hashIterations":600000}""");
        current.put("secretData", """
                {"salt":"dzrnSSxn7y0xPiS7Dv6B9A==","value":"qk5nB4B5I4ZWTUpCClrp0r59nom69VG00aA383urSCU="}""");
        assertThat(HASHES.matches("a".repeat(120) + "π", inspect().verifier())).isTrue();
    }

    @Test void conflictingCurrentPasswordsAndUnmodeledFactorsAreBlocked() {
        var other = input.user(0).withArray("credentials").addObject().put("type", "password");
        assertThat(inspect().reason()).isEqualTo(AMBIGUOUS_PASSWORD);
        other.put("type", "otp");
        assertThat(inspect().reason()).isEqualTo(RESTRICTED_ACCOUNT);
        input.user(0).putArray("credentials").addObject().put("type", "password-history");
        assertThat(inspect().reason()).isEqualTo(MISSING_PASSWORD);
    }

    @Test void missingOrFutureEvidenceNeverBecomesTrustedOnRetry() {
        input.proof(0).remove("identityVerifiedAt");
        assertThat(inspect().reason()).isEqualTo(MISSING_EVIDENCE);
        input.proof(0).put("identityVerifiedAt", Fixture.FROZEN.plusSeconds(1).toString());
        assertThat(inspect().reason()).isEqualTo(MISSING_EVIDENCE);
    }

    @Test void exportsCannotOverrideRestrictions() {
        input.proof(0).remove("restrictions");
        assertThat(inspect().reason()).isEqualTo(UNKNOWN_RESTRICTIONS);
        input.proof(0).put("restrictions", "CLEAR");
        current.put("temporary", true);
        assertThat(inspect().reason()).isEqualTo(RESTRICTED_ACCOUNT);
        current.remove("temporary");
        input.user(0).withArray("requiredActions").add("UPDATE_PASSWORD");
        assertThat(inspect().reason()).isEqualTo(RESTRICTED_ACCOUNT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "bad", """
            {"algorithm":"pbkdf2","hashIterations":210000}""", """
            {"algorithm":"pbkdf2-sha512","hashIterations":1}""", """
            {"algorithm":"pbkdf2-sha512","hashIterations":210000,"padding":1}""", """
            {"algorithm":"pbkdf2-sha512","hashIterations":210000,"hashIterations":210000}"""})
    void rejectsUnrecognizedOrContradictoryData(String data) {
        current.put("credentialData", data);
        assertThat(inspect().reason()).isEqualTo(UNSUPPORTED_PASSWORD);
        assertThat(inspect().verifier()).isNull();
    }
}
