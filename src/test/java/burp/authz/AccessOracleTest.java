package burp.authz;

import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class AccessOracleTest {

    private final AccessOracle oracle = new AccessOracle(null);

    private AuthMatrix.Verdict v(int status, String body) {
        return oracle.verdict(status, body, Collections.<String>emptyList());
    }

    @Test
    void healthyJsonThatMentionsTheSessionIsGranted() {
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, "{\"sessionExpired\":false,\"balance\":120}"));
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, "{\"sessionTimeout\":300,\"user\":\"alice\"}"));
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, "{\"message\":\"session is valid\",\"id\":7}"));
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, "{\"isSessionValid\":true}"));
    }

    @Test
    void aDeadSessionAnnouncedWithA200IsDenied() {
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "{\"Success\":false,\"Message\":\"Oturumunuz sonlanmıştır\"}"));
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "<p>Your session has expired. Please log in again.</p>"));
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "{\"error\":\"Session is no longer valid\"}"));
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "{\"sessionExpired\":true}"));
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "{\"isSessionValid\":false}"));
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, "{\"code\":\"SessionNotFound\"}"));
    }

    @Test
    void aSignInFormIsDeniedButOtherPasswordFormsAreNot() {
        String login = "<form action='/login'><input name='u'><input type=\"password\" name=\"p\"></form>";
        String changePassword = "<form><input type=\"password\" name=\"current\"><input type=\"password\" name=\"new\">"
                + "<input type=\"password\" name=\"confirm\"></form>";
        assertEquals(AuthMatrix.Verdict.DENIED, v(200, login));
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, changePassword),
                "a change-password page is an authenticated page, not a sign-in screen");
    }

    @Test
    void statusCodesKeepTheirMeaning() {
        assertEquals(AuthMatrix.Verdict.DENIED, v(401, ""));
        assertEquals(AuthMatrix.Verdict.DENIED, v(403, ""));
        assertEquals(AuthMatrix.Verdict.DENIED, v(302, ""));
        assertEquals(AuthMatrix.Verdict.DENIED, v(404, ""));
        assertEquals(AuthMatrix.Verdict.GRANTED, v(200, "{\"id\":1}"));
    }

    // ---- "benign path" must mean an error / health page, never an object whose id starts with those digits

    @Test
    void anObjectIdThatStartsLikeAStatusCodeIsNotAnErrorPage() {
        // Found against a banking API in a real Burp run: accounts numbered 5001, 5002 … were skipped by
        // every access-control check because "/500" matched the start of the id.
        assertFalse(oracle.isBenignPath("/api/accounts/5001"));
        assertFalse(oracle.isBenignPath("/api/accounts/5001/transactions"));
        assertFalse(oracle.isBenignPath("/api/orders/4041"));
        assertFalse(oracle.isBenignPath("/api/users/4031/profile"));
        assertFalse(oracle.isBenignPath("/invoices/40112/pdf"));
        assertFalse(oracle.isBenignPath("/api/v1/customers/500123/cards"));
    }

    @Test
    void realErrorPagesAreStillBenign() {
        assertTrue(oracle.isBenignPath("/404"));
        assertTrue(oracle.isBenignPath("/500"));
        assertTrue(oracle.isBenignPath("/403/"));
        assertTrue(oracle.isBenignPath("/errors/401.html"));
        assertTrue(oracle.isBenignPath("/500?from=/api/x"));
        assertTrue(oracle.isBenignPath("/error"));
        assertTrue(oracle.isBenignPath("/not-found"));
    }

    @Test
    void aRouteThatMerelyStartsWithHealthOrPingIsNotAHealthCheck() {
        assertFalse(oracle.isBenignPath("/healthcare/patients/12"));
        assertFalse(oracle.isBenignPath("/api/health-records/77"));
        assertFalse(oracle.isBenignPath("/api/pingback/7"));
    }

    @Test
    void realHealthChecksAreStillBenign() {
        assertTrue(oracle.isBenignPath("/health"));
        assertTrue(oracle.isBenignPath("/healthz"));
        assertTrue(oracle.isBenignPath("/api/health/live"));
        assertTrue(oracle.isBenignPath("/healthcheck"));
        assertTrue(oracle.isBenignPath("/health-check"));
        assertTrue(oracle.isBenignPath("/api/ping"));
        assertTrue(oracle.isBenignPath("/ping?t=1"));
    }

    @Test
    void preAuthAndPublicEndpointsAreStillBenign() {
        assertTrue(oracle.isBenignPath("/api/auth/login"));
        assertTrue(oracle.isBenignPath("/api/auth/logout"));
        assertTrue(oracle.isBenignPath("/api/public/rates"));
        assertTrue(oracle.isBenignPath("/.well-known/openid-configuration"));
        assertTrue(oracle.isBenignPath("/account/forgot-password"));
    }
}
