package burp.authz;

import burp.Finding;
import burp.authz.CrossAccountEvidence.Mode;
import burp.authz.CrossAccountEvidence.Outcome;
import burp.authz.CrossAccountEvidence.Result;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/**
 * An AI agent's cross-account claim is confirmed only on deterministic ownership evidence over the responses it
 * obtained; otherwise it is needs-review with a fixed confidence, never the model's number. Synthetic data only.
 */
class CrossAccountEvidenceTest {

    // The caller's own account (baseline) and another customer's account (what the id swap returned).
    private static final String OWN = "{\"customerNo\":\"C-1001\",\"email\":\"alice@bank.test\","
            + "\"iban\":\"TR110000000000000000001001\",\"balance\":\"120.00\"}";
    private static final String FOREIGN = "{\"customerNo\":\"C-2002\",\"email\":\"bob@bank.test\","
            + "\"iban\":\"TR220000000000000000002002\",\"balance\":\"75.50\"}";
    private static final String NOT_FOUND = "{\"error\":\"account not found\",\"code\":404}";
    private static final String SWAP_REQ = "GET /api/accounts/2002 HTTP/1.1\r\nHost: bank.test\r\n\r\n";

    /** A finding as the agent reported it after the AI verifier agreed with it: confirmed at 95%. */
    private static Finding modelConfirmed(String type) {
        Finding f = new Finding(type, "High", 0.95, "agent claim", "https://bank.test/api/accounts/2002",
                "agent evidence", "", "");
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        return f;
    }

    private static void assertNeedsReview(Finding f) {
        assertNotEquals(Finding.OracleVerdict.CONFIRMED, f.getOracleVerdict());
        assertTrue(f.isNeedsReview());
        assertEquals(CrossAccountEvidence.REVIEW_CONFIDENCE, f.getConfidence(), 1e-9, "fixed, not the model's number");
        assertNotEquals("High", f.getEffectiveSeverity());
        assertFalse(f.getVerificationSteps().isEmpty(), "the reason must be recorded");
    }

    // ---------------------------------------------------------------- positive

    @Test
    void realCrossOwnerEvidenceWithAControlIsConfirmed() {
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, FOREIGN, NOT_FOUND, SWAP_REQ);
        assertEquals(Outcome.CROSS_OWNER, r.outcome);
        assertTrue(r.foreignTokenCount > 0);

        Finding f = modelConfirmed("IDOR");
        CrossAccountEvidence.applyTo(f, r, true);
        assertEquals(Finding.OracleVerdict.CONFIRMED, f.getOracleVerdict());
        assertFalse(f.isNeedsReview());
        assertEquals(CrossAccountEvidence.CONFIRMED_CONFIDENCE, f.getConfidence(), 1e-9);
        assertEquals("High", f.getEffectiveSeverity());
    }

    @Test
    void evidenceWithoutTheVerifierConfirmingIsReview() {
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, FOREIGN, NOT_FOUND, SWAP_REQ);
        Finding f = modelConfirmed("BOLA");
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        CrossAccountEvidence.applyTo(f, r, false);
        assertNeedsReview(f);
    }

    // ---------------------------------------------------------------- negative

    @Test
    void modelSaysConfirmedButThereIsNoOwnershipEvidence() {
        String noIdentity = "{\"status\":\"ok\",\"balance\":\"75.50\",\"currency\":\"TRY\"}";
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, noIdentity, NOT_FOUND, SWAP_REQ);
        assertEquals(Outcome.NO_FOREIGN_OWNER_DATA, r.outcome);
        Finding f = modelConfirmed("Broken Access Control");
        CrossAccountEvidence.applyTo(f, r, true);
        assertNeedsReview(f);
    }

    @Test
    void publicOrSharedDataIsNotConfirmed() {
        // The id swap and an unauthenticated control both get the same public record.
        String publicRecord = "{\"branch\":\"Central\",\"email\":\"info@bank.test\",\"phone\":\"08500000000\"}";
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, publicRecord, publicRecord, SWAP_REQ);
        assertEquals(Outcome.PUBLIC_OR_IGNORED, r.outcome);
        Finding f = modelConfirmed("IDOR");
        CrossAccountEvidence.applyTo(f, r, true);
        assertNeedsReview(f);
    }

    @Test
    void theCallersOwnDataIsNotConfirmed() {
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, OWN, NOT_FOUND, SWAP_REQ);
        assertEquals(Outcome.OWN_DATA, r.outcome);
        Finding f = modelConfirmed("IDOR");
        CrossAccountEvidence.applyTo(f, r, true);
        assertNeedsReview(f);
    }

    @Test
    void foreignDataWithoutAControlCannotRuleOutPublicData() {
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, FOREIGN, null, SWAP_REQ);
        assertEquals(Outcome.NO_CONTROL, r.outcome);
        assertFalse(r.backsConfirmation());
    }

    @Test
    void anIdTheAgentInjectedAndTheServerEchoedIsNotEvidence() {
        String echoed = "{\"customerNo\":\"C-2002\",\"result\":\"no data\"}";
        String req = "GET /api/customers?customerNo=C-2002 HTTP/1.1\r\nHost: bank.test\r\n\r\n";
        Result r = CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, echoed, NOT_FOUND, req);
        assertNotEquals(Outcome.CROSS_OWNER, r.outcome);
    }

    @Test
    void sameObjectUnderTwoSessionsIsALeadNotProof() {
        Result r = CrossAccountEvidence.assess(Mode.SESSION_SWAP, 200, FOREIGN, FOREIGN, NOT_FOUND, SWAP_REQ);
        assertEquals(Outcome.SAME_OBJECT_UNPROVEN, r.outcome);
        Finding f = modelConfirmed("Broken Object Level Authorization");
        CrossAccountEvidence.applyTo(f, r, true);
        assertNeedsReview(f);
    }

    @Test
    void otherIdentityGettingItsOwnDataIsScoped() {
        Result r = CrossAccountEvidence.assess(Mode.SESSION_SWAP, 200, OWN, FOREIGN, NOT_FOUND, SWAP_REQ);
        assertEquals(Outcome.SCOPED, r.outcome);
    }

    @Test
    void deniedOrLoginResponsesAreNotAccess() {
        assertEquals(Outcome.DENIED,
                CrossAccountEvidence.assess(Mode.ID_SWAP, 403, OWN, FOREIGN, NOT_FOUND, SWAP_REQ).outcome);
        assertEquals(Outcome.DENIED, CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN,
                "{\"Message\":\"Oturumunuz sonlanmıştır\",\"email\":\"bob@bank.test\"}", NOT_FOUND, SWAP_REQ).outcome);
    }

    @Test
    void unknownOriginOrEmptyBodiesAreNotJudgeable() {
        assertEquals(Outcome.NOT_JUDGEABLE,
                CrossAccountEvidence.assess(null, 200, OWN, FOREIGN, NOT_FOUND, SWAP_REQ).outcome);
        assertEquals(Outcome.NOT_JUDGEABLE,
                CrossAccountEvidence.assess(Mode.ID_SWAP, 200, "", FOREIGN, NOT_FOUND, SWAP_REQ).outcome);
        assertEquals(Outcome.NOT_JUDGEABLE,
                CrossAccountEvidence.assess(Mode.ID_SWAP, 200, OWN, " ", NOT_FOUND, SWAP_REQ).outcome);
    }

    // ---------------------------------------------------------------- classification / control endpoint

    @Test
    void crossAccountKindsAreRecognisedUnderTheTurkishLocale() {
        Locale saved = Locale.getDefault();
        try {
            Locale.setDefault(new Locale("tr", "TR"));
            assertTrue(CrossAccountEvidence.isCrossAccountClaim("IDOR"));
            assertTrue(CrossAccountEvidence.isCrossAccountClaim("BOLA (Insecure Direct Object Reference)"));
            assertTrue(CrossAccountEvidence.isCrossAccountClaim("Broken Access Control"));
            assertTrue(CrossAccountEvidence.isCrossAccountClaim("Broken Object Level Authorization"));
            assertTrue(CrossAccountEvidence.isCrossAccountClaim("Access Control Issue"));
            assertFalse(CrossAccountEvidence.isCrossAccountClaim("Vertical Privilege Escalation"));
            assertFalse(CrossAccountEvidence.isCrossAccountClaim("Business Logic"));
            assertFalse(CrossAccountEvidence.isCrossAccountClaim("Authentication"));
            assertFalse(CrossAccountEvidence.isCrossAccountClaim(null));
        } finally {
            Locale.setDefault(saved);
        }
    }

    @Test
    void aControlMustBeOnTheSameEndpoint() {
        assertTrue(CrossAccountEvidence.sameEndpoint(SWAP_REQ, "GET /api/accounts/999999999 HTTP/1.1\r\n"));
        assertTrue(CrossAccountEvidence.sameEndpoint(SWAP_REQ, "GET https://bank.test/api/accounts/1?x=1 HTTP/1.1\r\n"));
        assertFalse(CrossAccountEvidence.sameEndpoint(SWAP_REQ, "GET /api/public/rates HTTP/1.1\r\n"));
        assertFalse(CrossAccountEvidence.sameEndpoint(SWAP_REQ, "POST /api/accounts/2002 HTTP/1.1\r\n"));
        assertFalse(CrossAccountEvidence.sameEndpoint(SWAP_REQ, null));
    }
}
