package burp.authz;

import burp.Finding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Authorization-matrix V1/V2 violations must be judged on what the unauthorized identity actually received.
 * When that response is missing they must not come out confirmed: they go to needs-review with the reason.
 * All data is synthetic.
 */
class MatrixEvidenceTest {

    private final AccessOracle oracle = new AccessOracle(null);

    private static AuthMatrix.Cell cell(AuthMatrix.Verdict v, int status, String body) {
        AuthMatrix.Cell c = new AuthMatrix.Cell(v, status, body.length());
        c.bodySnippet = body;
        return c;
    }

    private static AuthMatrix matrix(String... roles) {
        AuthMatrix m = new AuthMatrix();
        for (String r : roles) m.roles.add(r);
        return m;
    }

    private static AuthMatrix.Violation only(List<AuthMatrix.Violation> vs, String typePart) {
        AuthMatrix.Violation found = null;
        for (AuthMatrix.Violation v : vs) {
            if (v.type.contains(typePart)) {
                assertNull(found, "expected one " + typePart + " violation");
                found = v;
            }
        }
        assertNotNull(found, "no " + typePart + " violation");
        return found;
    }

    private static Finding findingOf(AuthMatrix.Violation v) {
        return new Finding(v.type, v.severity, v.confidence, v.description, v.url, v.evidence, "", v.remediation);
    }

    @Test
    void unauthenticatedViolationCarriesTheAnonymousResponse() {
        AuthMatrix m = matrix("anonymous", "user");
        AuthMatrix.Row row = new AuthMatrix.Row("GET", "/api/account/profile", "https://bank.test/api/account/profile", false);
        String anonBody = "{\"name\":\"Synthetic Person\",\"email\":\"person@bank.test\"}";
        row.byRole.put("anonymous", cell(AuthMatrix.Verdict.GRANTED, 200, anonBody));
        row.byRole.put("user", cell(AuthMatrix.Verdict.GRANTED, 200, anonBody));
        m.rows.add(row);

        AuthMatrix.Violation v = only(oracle.detectViolations(m), "Unauthenticated");
        assertEquals(anonBody, v.unauthorizedBody, "the judge must be shown what the anonymous caller received");
        assertEquals(MatrixEvidence.Route.UNAUTHORIZED_RESPONSE, MatrixEvidence.route(v));
    }

    @Test
    void verticalViolationCarriesTheLowRoleResponseAndTheAnonymousControl() {
        AuthMatrix m = matrix("anonymous", "user", "admin");
        AuthMatrix.Row row = new AuthMatrix.Row("GET", "/admin/users", "https://bank.test/admin/users", false);
        String denied = "{\"error\":\"unauthorized\"}";
        String userBody = "{\"users\":[{\"id\":\"u-1\"},{\"id\":\"u-2\"}]}";
        row.byRole.put("anonymous", cell(AuthMatrix.Verdict.DENIED, 401, denied));
        row.byRole.put("user", cell(AuthMatrix.Verdict.GRANTED, 200, userBody));
        row.byRole.put("admin", cell(AuthMatrix.Verdict.GRANTED, 200, userBody));
        m.rows.add(row);

        AuthMatrix.Violation v = only(oracle.detectViolations(m), "Vertical");
        assertEquals(userBody, v.unauthorizedBody);
        assertEquals(denied, v.controlBody);
        assertNull(v.baselineBody, "V2 must not be routed to the session-swap judge");
        assertEquals(MatrixEvidence.Route.UNAUTHORIZED_RESPONSE, MatrixEvidence.route(v));
    }

    @Test
    void missingUnauthorizedResponseIsNeverConfirmedAndGoesToReview() {
        AuthMatrix m = matrix("anonymous", "user");
        AuthMatrix.Row row = new AuthMatrix.Row("GET", "/api/account/profile", "https://bank.test/api/account/profile", false);
        row.byRole.put("anonymous", cell(AuthMatrix.Verdict.GRANTED, 200, "  "));
        row.byRole.put("user", cell(AuthMatrix.Verdict.GRANTED, 200, "{\"name\":\"Synthetic Person\"}"));
        m.rows.add(row);

        AuthMatrix.Violation v = only(oracle.detectViolations(m), "Unauthenticated");
        assertEquals(MatrixEvidence.Route.MISSING_RESPONSE, MatrixEvidence.route(v));

        Finding f = findingOf(v);
        // Even a finding something already called confirmed (e.g. a model) must not stay so without evidence.
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        f.setConfidence(0.95);
        MatrixEvidence.markUnjudgeable(f);
        assertNotEquals(Finding.OracleVerdict.CONFIRMED, f.getOracleVerdict());
        assertTrue(f.isNeedsReview());
        assertTrue(f.getConfidence() < 0.5);
        assertNotEquals("High", f.getEffectiveSeverity());
        assertFalse(f.getVerificationSteps().isEmpty(), "the reason must be recorded");
    }

    @Test
    void aViolationWithNoBodyAtAllIsMissing() {
        AuthMatrix.Violation v = new AuthMatrix.Violation();
        v.type = "Broken Access Control (Unauthenticated)";
        assertEquals(MatrixEvidence.Route.MISSING_RESPONSE, MatrixEvidence.route(v));
        assertEquals(MatrixEvidence.Route.MISSING_RESPONSE, MatrixEvidence.route(null));
    }

    @Test
    void horizontalViolationStillGoesToTheSessionSwapJudge() {
        AuthMatrix m = matrix("anonymous", "alice", "bob");
        AuthMatrix.Row row = new AuthMatrix.Row("GET", "/api/accounts/7", "https://bank.test/api/accounts/7", true);
        row.byRole.put("anonymous", cell(AuthMatrix.Verdict.DENIED, 401, "{\"error\":\"unauthorized\"}"));
        row.byRole.put("alice", cell(AuthMatrix.Verdict.GRANTED, 200, "{\"iban\":\"TR000000000000000000000001\"}"));
        row.byRole.put("bob", cell(AuthMatrix.Verdict.GRANTED, 200, "{\"iban\":\"TR000000000000000000000001\"}"));
        m.rows.add(row);

        AuthMatrix.Violation v = only(oracle.detectViolations(m), "BOLA");
        assertEquals(MatrixEvidence.Route.SESSION_SWAP, MatrixEvidence.route(v));
    }

    /** On a test bank a model called a real vertical escalation (a customer reading the admin list) a false positive. */
    @Test
    void aModelAloneCannotHideAViolationTheMatrixRuleFound() {
        assertFalse(MatrixEvidence.refutationMayHide("The response looks like normal user data."),
                "a model's 'not a vulnerability' must not make the violation disappear");
        assertFalse(MatrixEvidence.refutationMayHide(null));
        assertFalse(MatrixEvidence.refutationMayHide(""));
        assertTrue(MatrixEvidence.refutationMayHide("Deterministik kapı: the response is an error page"),
                "a deterministic rule may still dismiss it");
    }

    @Test
    void aViolationTheModelRefutedStaysVisibleForReview() {
        Finding f = new Finding("Vertical Privilege Escalation", "High", 0.8, "d", "https://bank.test/api/admin/customers", "e", "", "r");
        MatrixEvidence.keepForReview(f, "looks fine to me");
        assertFalse(f.isFalsePositive(), "not hidden as a false positive");
        assertTrue(f.isNeedsReview(), "shown under review");
        assertEquals(Finding.OracleVerdict.INCONCLUSIVE, f.getOracleVerdict(), "never confirmed by this");
        assertTrue(f.getConfidence() <= MatrixEvidence.UNJUDGED_CONFIDENCE_CAP, "capped like any unjudged violation");
        assertTrue(f.isForReview(), "the task screen counts it under review");
    }
    @Test
    void twoAccountsOfTheSameRoleOnOneAdminRouteAreOneViolation() {
        // Seen in a real Burp run: alice and bob were both "customer", the harvester named the second
        // "customer#2", and one admin route produced two Vertical Privilege Escalation findings.
        AuthMatrix m = matrix("anonymous", "customer", "customer#2", "admin");
        AuthMatrix.Row row = new AuthMatrix.Row("GET", "/api/admin/feature-flags", "https://bank.test/api/admin/feature-flags", false);
        String flags = "{\"flags\":{\"beta\":true}}";
        row.byRole.put("anonymous", cell(AuthMatrix.Verdict.DENIED, 401, "{\"error\":\"unauthorized\"}"));
        row.byRole.put("customer", cell(AuthMatrix.Verdict.GRANTED, 200, flags));
        row.byRole.put("customer#2", cell(AuthMatrix.Verdict.GRANTED, 200, flags));
        row.byRole.put("admin", cell(AuthMatrix.Verdict.GRANTED, 200, flags));
        m.rows.add(row);

        AuthMatrix.Violation v = only(oracle.detectViolations(m), "Vertical");
        assertTrue(v.evidence.contains("customer#2") && v.evidence.contains("customer,"),
                "both identities are named in the one finding: " + v.evidence);
        assertEquals(flags, v.unauthorizedBody);
    }

    @Test
    void anInconclusiveFindingIsNeverCountedAsConfirmed() {
        // Seen in a real Burp run: the model could not be reached, the verdict became INCONCLUSIVE at 49 %,
        // and the task screen still listed the finding under "confirmed".
        Finding f = new Finding("Vertical Privilege Escalation", "High", 0.75, "d", "https://bank.test/api/admin/x", "e", "", "r");
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        assertTrue(f.isForReview(), "nothing decided it: it is a lead to verify");

        Finding proven = new Finding("Horizontal Access (BOLA)", "High", 0.9, "d", "https://bank.test/api/accounts/5002", "e", "", "r");
        proven.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        proven.markDeterministicProof();
        assertFalse(proven.isForReview(), "a deterministic proof still stands when the model could not answer");
    }
}
