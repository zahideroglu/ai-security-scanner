package burp.report;

import burp.Finding;
import burp.authz.CrossAccountEvidence;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * "Deterministic evidence" is claimed — in the report and in the severity cap — only when a deterministic check
 * recorded that it proved the finding. A stored control response or a model's CONFIRMED is not that. Synthetic.
 */
class DeterministicEvidenceClaimTest {

    private static final String DETERMINISTIC = "Deterministik kanıt mevcut";

    private static Finding high(double confidence) {
        return new Finding("IDOR", "High", confidence, "d", "https://shop.test/api/orders/41", "e", "", "");
    }

    // ------------------------------------------------------------------ negative

    @Test
    void aStoredControlResponseAloneIsNotDeterministicEvidence() {
        Finding f = high(0.8);
        f.setHttpResponse("{\"owner\":\"bob\"}");
        f.setControlResponse("{\"error\":\"not found\"}");
        assertFalse(f.hasDeterministicEvidence());
        assertNotEquals(DETERMINISTIC, ProReportGenerator.evidenceLabel(f));
    }

    @Test
    void aModelOnlyConfirmationIsReportedAsModelJudgement() {
        Finding f = high(0.9);
        f.setHttpResponse("{\"owner\":\"bob\"}");
        f.setControlResponse("{\"error\":\"not found\"}");
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED); // what ScanManager.applyVerdict sets on an AI "yes"
        assertFalse(f.hasDeterministicEvidence());
        assertTrue(f.isModelJudgementOnly());
        String label = ProReportGenerator.evidenceLabel(f);
        assertNotEquals(DETERMINISTIC, label);
        assertTrue(label.contains("AI"), label);
    }

    @Test
    void aNeedsReviewFindingWithAControlDoesNotEscapeTheCap() {
        Finding f = high(0.8); // confidence alone would let it stand as High
        f.setHttpResponse("{\"owner\":\"bob\"}");
        f.setControlResponse("{\"error\":\"not found\"}");
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        f.setNeedsReview(true);
        assertEquals("Medium", f.getEffectiveSeverity());
        assertEquals("Doğrulama gerekli", ProReportGenerator.evidenceLabel(f));
    }

    @Test
    void aRefutedProofNoLongerClaimsDeterministicEvidence() {
        Finding f = high(0.9);
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        f.markDeterministicProof();
        f.setOracleVerdict(Finding.OracleVerdict.REFUTED);
        assertFalse(f.hasDeterministicEvidence());
    }

    @Test
    void crossAccountEvidenceThatDoesNotBackTheClaimRecordsNoProof() {
        CrossAccountEvidence.Result r = CrossAccountEvidence.assess(CrossAccountEvidence.Mode.ID_SWAP, 200,
                "{\"email\":\"alice@bank.test\"}", "{\"email\":\"bob@bank.test\"}", null,
                "GET /api/accounts/2 HTTP/1.1\r\nHost: bank.test\r\n\r\n");
        assertFalse(r.backsConfirmation());
        Finding f = high(0.95);
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        CrossAccountEvidence.applyTo(f, r, true);
        assertFalse(f.hasDeterministicEvidence());
        assertNotEquals(DETERMINISTIC, ProReportGenerator.evidenceLabel(f));
    }

    // ------------------------------------------------------------------ positive

    @Test
    void aGenuinelyDeterministicFindingIsReportedAsSuch() {
        String own = "{\"customerNo\":\"C-1001\",\"email\":\"alice@bank.test\"}";
        String foreign = "{\"customerNo\":\"C-2002\",\"email\":\"bob@bank.test\"}";
        String control = "{\"error\":\"account not found\",\"code\":404}";
        CrossAccountEvidence.Result r = CrossAccountEvidence.assess(CrossAccountEvidence.Mode.ID_SWAP, 200,
                own, foreign, control, "GET /api/accounts/2002 HTTP/1.1\r\nHost: bank.test\r\n\r\n");
        assertTrue(r.backsConfirmation());
        Finding f = high(0.95);
        CrossAccountEvidence.applyTo(f, r, true);
        assertTrue(f.hasDeterministicEvidence());
        assertFalse(f.isModelJudgementOnly());
        assertEquals(DETERMINISTIC, ProReportGenerator.evidenceLabel(f));

        // A proven finding later left inconclusive keeps its exemption from the inconclusive cap.
        Finding g = high(0.9);
        g.markDeterministicProof();
        g.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        assertEquals("High", g.getEffectiveSeverity());
    }
}
