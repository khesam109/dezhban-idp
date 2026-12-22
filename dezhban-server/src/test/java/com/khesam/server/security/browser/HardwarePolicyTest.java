package com.khesam.server.security.browser;

import com.khesam.authentication.api.CertificateStatus;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.data.entity.HardwareChallenge;
import com.khesam.authentication.domain.HardwareDenial;
import com.khesam.authentication.security.hardware.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.file.*;
import java.time.*;
import java.util.UUID;

import static com.khesam.authentication.domain.LoginReason.*;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class HardwarePolicyTest {
    private TestCompanyToken company;
    private Instant now;
    private Path chain;
    private final UUID flow = UUID.randomUUID();
    private final byte[] binding = new byte[32];

    @BeforeAll void setup(@TempDir Path temp) throws Exception {
        company = new TestCompanyToken();
        chain = Files.write(temp.resolve("root.der"), company.root.getEncoded());
        now = Instant.now();
    }

    private HardwarePolicy policy(Format format, Scheme scheme) {
        return new HardwarePolicy("https://login.example.org", "v1", "company", format, scheme);
    }

    @ParameterizedTest @EnumSource(Format.class)
    void onlyThePinnedSchemeAndExactContentVerify(Format format) throws Exception {
        for (var scheme : Scheme.values()) {
            var policy = policy(format, scheme);
            var row = new HardwareChallenge(flow, binding, format, "v1", now);
            var request = policy.login(row);
            var answer = company.sign(request);
            HardwareSignatures.verify(request, answer, company.leaf);
            var changed = new Challenge(request.id(), request.expiresAt(), format, scheme, "AQID");
            assertThatThrownBy(() -> HardwareSignatures.verify(changed, answer, company.leaf))
                    .isInstanceOf(HardwareDenial.class);
            var wrongScheme = scheme == Scheme.PSS_SHA256 ? Scheme.PKCS1_SHA256 : Scheme.PSS_SHA256;
            var wrong = new Challenge(request.id(), request.expiresAt(), format, wrongScheme, request.message());
            assertThatThrownBy(() -> HardwareSignatures.verify(wrong, answer, company.leaf))
                    .isInstanceOf(HardwareDenial.class);
            assertThatThrownBy(() -> HardwareSignatures.verify(request, answer, company.root))
                    .isInstanceOf(HardwareDenial.class);
            var rewrapped = new Submission(answer.id(), answer.format(), answer.certificateSha256(), answer.signature() + "AA");
            assertThatThrownBy(() -> HardwareSignatures.verify(request, rewrapped, company.leaf))
                    .isInstanceOf(HardwareDenial.class);
        }
    }

    @Test void cannotSupplyEmbeddedContentToDetachedVerifier() throws Exception {
        var request = policy(Format.CMS_ATTACHED, Scheme.PSS_SHA256).enrollment(flow, now.plusSeconds(60));
        var answer = company.sign(request);
        var expected = new Challenge(request.id(), request.expiresAt(), Format.CMS_DETACHED, request.scheme(), request.message());
        var disguised = new Submission(answer.id(), "CMS_DETACHED", answer.certificateSha256(), answer.signature());
        assertThatThrownBy(() -> HardwareSignatures.verify(expected, disguised, company.leaf))
                .isInstanceOf(HardwareDenial.class).hasMessage(FORMAT_MISMATCH.name());
    }

    @Test void wrongBrowserCannotBurnChallengeAndDeadlineIsExclusive() {
        var row = new HardwareChallenge(flow, binding, Format.RAW_RSA, "v1", now);
        assertThatThrownBy(() -> row.consume(flow, new byte[31], Format.RAW_RSA, "v1", now)).isInstanceOf(HardwareDenial.class);
        assertThatThrownBy(() -> row.consume(flow, binding, Format.RAW_RSA, "v2", now)).isInstanceOf(HardwareDenial.class);
        assertThatThrownBy(() -> row.consume(flow, binding, Format.RAW_RSA, "v1", now.plusSeconds(120)))
                .isInstanceOf(HardwareDenial.class);
        row.consume(flow, binding, Format.RAW_RSA, "v1", now);
        assertThatThrownBy(() -> row.consume(flow, binding, Format.RAW_RSA, "v1", now)).isInstanceOf(HardwareDenial.class);
    }

    private HardwareTrust trust(CertificateStatus validator) throws Exception {
        return new HardwareTrust(chain, TestCompanyToken.POLICY, "company", Clock.fixed(now, ZoneOffset.UTC), validator);
    }

    @Test void requirePinnedIssuerPolicyValidityAndFreshCorrelatedStatus() throws Exception {
        var checker = trust((id, hash, profile) -> new CertificateStatus.Decision(id, hash, profile,
                CertificateStatus.State.GOOD, now, now.plusSeconds(300)));
        var leaf = checker.inspect(company.leaf.getEncoded());
        assertThat(checker.requireStatus(leaf)).isEqualTo(now.plusSeconds(60));
        var expired = company.issue(company.token, false, now.minusSeconds(20));
        assertThatThrownBy(() -> checker.inspect(expired.getEncoded())).isInstanceOf(HardwareDenial.class);
        var wrongPolicy = new HardwareTrust(chain, "1.2.3.4", "company", Clock.systemUTC(), (id,h,p) -> null);
        assertThatThrownBy(() -> wrongPolicy.inspect(company.leaf.getEncoded())).isInstanceOf(HardwareDenial.class);
        var foreign = new TestCompanyToken();
        assertThatThrownBy(() -> checker.inspect(foreign.leaf.getEncoded())).isInstanceOf(HardwareDenial.class);
        var stale = trust((id,h,p) -> new CertificateStatus.Decision(id,h,p,CertificateStatus.State.GOOD,
                now.minusSeconds(60), now.plusSeconds(60)));
        assertThatThrownBy(() -> stale.requireStatus(leaf)).hasMessage(STATUS_UNAVAILABLE.name());
        var mixed = trust((id,h,p) -> new CertificateStatus.Decision(UUID.randomUUID(),h,p,
                CertificateStatus.State.REVOKED, now, now.plusSeconds(60)));
        assertThatThrownBy(() -> mixed.requireStatus(leaf)).hasMessage(STATUS_UNAVAILABLE.name());
    }
}
