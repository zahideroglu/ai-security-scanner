package burp.ai;

import burp.ai.AIFalsePositiveFilter.AccessMode;
import burp.ai.AIFalsePositiveFilter.ValidationResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AccessControlGateTest {

    /** A realistic account record: many shared keys, few owner-specific values. */
    private static String account(String id, String email, String iban) {
        return "{\"id\":" + id + ",\"status\":\"active\",\"currency\":\"TRY\",\"type\":\"checking\",\"branch\":\"0412\","
                + "\"limits\":{\"daily\":5000,\"monthly\":50000,\"overdraft\":false},\"flags\":{\"blocked\":false,"
                + "\"dormant\":false,\"joint\":false},\"channel\":\"mobile\",\"language\":\"tr\",\"tier\":\"standard\","
                + "\"product\":{\"code\":\"VADESIZ\",\"family\":\"deposit\",\"interest\":\"none\",\"statement\":\"monthly\"},"
                + "\"permissions\":[\"view\",\"transfer\",\"export\",\"close\"],\"notifications\":{\"sms\":true,\"push\":true,"
                + "\"mail\":false},\"region\":\"marmara\",\"segment\":\"retail\",\"kyc\":\"verified\",\"version\":\"v3\","
                + "\"email\":\"" + email + "\",\"iban\":\"" + iban + "\"}";
    }

    private static final String ALICE = account("41", "alice@bank.example", "TR330006100519786457841326");
    private static final String BOB   = account("42", "bob@bank.example",   "TR640006200119000006672315");
    private static final String NOT_FOUND = "{\"error\":\"not found\",\"code\":404}";
    private static final String CATALOG = "{\"items\":[{\"sku\":\"A1\",\"name\":\"Card holder\",\"price\":120},"
            + "{\"sku\":\"B2\",\"name\":\"Sticker pack\",\"price\":35}],\"total\":2}";

    // ---------------- ID_SWAP ----------------

    @Test
    void idSwap_anotherOwnersLookAlikeRecordIsNeverRefuted() {
        // Same shape, different owner: the fuzzy equivalence alone says "equal", the owner tokens say otherwise.
        assertTrue(burp.authz.OwnershipOracle.bodiesEquivalent(BOB, ALICE), "precondition: the records look alike");
        ValidationResult r = AIFalsePositiveFilter.accessControlGate(AccessMode.ID_SWAP, ALICE, BOB, NOT_FOUND);
        assertNull(r, "must go to the AI vote, not be auto-refuted as 'the caller's own data'");
    }

    @Test
    void idSwap_theCallersOwnDataIsRefuted() {
        String aliceAgain = ALICE.replace("\"tier\":\"standard\"", "\"tier\":\"standard\",\"ts\":1700000001");
        ValidationResult r = AIFalsePositiveFilter.accessControlGate(AccessMode.ID_SWAP, ALICE, aliceAgain, NOT_FOUND);
        assertNotNull(r);
        assertFalse(r.isValidVulnerability);
        assertFalse(r.verificationUnavailable);
    }

    @Test
    void idSwap_anIgnoredIdIsRefuted() {
        ValidationResult r = AIFalsePositiveFilter.accessControlGate(AccessMode.ID_SWAP, ALICE, NOT_FOUND, NOT_FOUND);
        assertNotNull(r);
        assertFalse(r.isValidVulnerability);
    }

    @Test
    void idSwap_anEmptyBodyIsUnjudgeable() {
        ValidationResult r = AIFalsePositiveFilter.accessControlGate(AccessMode.ID_SWAP, ALICE, "  ", NOT_FOUND);
        assertNotNull(r);
        assertTrue(r.verificationUnavailable);
    }

    // ---------------- SESSION_SWAP ----------------

    @Test
    void sessionSwap_twoIdentitiesGettingTheSamePersonalObjectIsALead() {
        ValidationResult r = AIFalsePositiveFilter.judgeSessionSwap(ALICE, ALICE, "{\"error\":\"unauthorized\"}");
        assertTrue(r.isValidVulnerability, "identical bodies are the SIGNATURE of horizontal access here");
        assertTrue(r.needsManualReview, "ownership is unknown to the matrix → never a silent confirmation");
        assertFalse(r.verificationUnavailable);
    }

    @Test
    void sessionSwap_perIdentityScopedDataIsNotAViolation() {
        ValidationResult r = AIFalsePositiveFilter.judgeSessionSwap(ALICE, CATALOG, "{\"error\":\"unauthorized\"}");
        assertFalse(r.isValidVulnerability);
    }

    @Test
    void sessionSwap_sharedReferenceDataIsNotAViolation() {
        ValidationResult r = AIFalsePositiveFilter.judgeSessionSwap(CATALOG, CATALOG, "{\"error\":\"unauthorized\"}");
        assertFalse(r.isValidVulnerability, "no personal data in it → shared / reference data");
    }

    @Test
    void sessionSwap_whatAnonymousAlsoGetsIsPublic() {
        ValidationResult r = AIFalsePositiveFilter.judgeSessionSwap(ALICE, ALICE, ALICE);
        assertFalse(r.isValidVulnerability);
    }
}
