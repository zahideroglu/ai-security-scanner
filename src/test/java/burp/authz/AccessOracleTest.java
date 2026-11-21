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
}
