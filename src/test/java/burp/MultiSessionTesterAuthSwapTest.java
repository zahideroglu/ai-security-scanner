package burp;

import burp.MultiSessionTester.UserSession;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Replaying a request as another identity must produce a request the server can read, carrying that
 * identity's tokens and none of the original caller's.
 *
 * Found in a real Burp run against a REST API: every GET replayed by the authorization matrix and the
 * BOLA engine hung until the timeout. The swap rebuilt the request line by line and lost the blank line
 * that ends the header block whenever the request had no body, so the server kept waiting for the rest
 * of the headers.
 */
class MultiSessionTesterAuthSwapTest {

    private static final String ALICE = "Bearer alice-token-AAAA";
    private static final String BOB = "Bearer bob-token-BBBB";

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    private static String text(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }

    /** Helpers that convert bytes and text the way Burp does (one byte, one char). */
    private static IExtensionHelpers helpers() {
        IExtensionHelpers h = mock(IExtensionHelpers.class);
        lenient().when(h.bytesToString(any(byte[].class))).thenAnswer(i -> text((byte[]) i.getArgument(0)));
        lenient().when(h.stringToBytes(anyString())).thenAnswer(i -> bytes((String) i.getArgument(0)));
        return h;
    }

    private static MultiSessionTester tester(IBurpExtenderCallbacks cb) {
        PrintWriter sink = new PrintWriter(new StringWriter());
        return new MultiSessionTester(cb, helpers(), null, sink, sink);
    }

    private static UserSession session(String... headerThenValue) {
        UserSession s = new UserSession();
        s.id = "s1";
        s.roleName = "bob";
        s.homeHosts = java.util.Collections.singleton("bank.test");
        s.authTokens = new LinkedHashMap<>();
        for (int i = 0; i + 1 < headerThenValue.length; i += 2) s.authTokens.put(headerThenValue[i], headerThenValue[i + 1]);
        return s;
    }

    private static int count(String haystack, String needle) {
        int n = 0;
        for (int i = haystack.indexOf(needle); i >= 0; i = haystack.indexOf(needle, i + needle.length())) n++;
        return n;
    }

    private static final String GET_AS_ALICE =
            "GET /api/accounts/5001/transactions HTTP/1.1\r\n"
          + "Host: bank.test\r\n"
          + "User-Agent: Mozilla/5.0\r\n"
          + "Accept: application/json\r\n"
          + "Authorization: " + ALICE + "\r\n"
          + "\r\n";

    @Test
    void aGetWithoutBodyKeepsTheBlankLineThatEndsItsHeaders() {
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(GET_AS_ALICE), session("Authorization", BOB), "bank.test"));

        assertTrue(out.endsWith("\r\n\r\n"),
                "a request with no body must still end its header block with a blank line, got: "
                        + out.replace("\r", "\\r").replace("\n", "\\n"));
        assertEquals(1, count(out, "\r\n\r\n"), "exactly one header/body separator");
    }

    @Test
    void theReplayCarriesTheOtherIdentityAndNothingOfTheOriginalCaller() {
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(GET_AS_ALICE), session("Authorization", BOB), "bank.test"));

        assertTrue(out.startsWith("GET /api/accounts/5001/transactions HTTP/1.1\r\n"), "request line untouched");
        assertEquals(1, count(out.toLowerCase(java.util.Locale.ROOT), "\r\nauthorization:"), "one Authorization header");
        assertTrue(out.contains("Authorization: " + BOB + "\r\n"));
        assertFalse(out.contains("alice-token"), "the original caller's token must not survive the swap");
        assertTrue(out.contains("Host: bank.test\r\n") && out.contains("Accept: application/json\r\n"),
                "other headers are preserved");
    }

    @Test
    void everyKindOfCredentialHeaderOfTheOriginalCallerIsRemoved() {
        String req = "GET /api/me HTTP/1.1\r\n"
                + "Host: bank.test\r\n"
                + "cookie: sid=alice-cookie\r\n"
                + "AUTHORIZATION: " + ALICE + "\r\n"
                + "X-Auth-Token: alice-x-auth\r\n"
                + "x-api-key: alice-api-key\r\n"
                + "X-Access-Token: alice-access\r\n"
                + "\r\n";
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(req), session("Cookie", "sid=bob-cookie"), "bank.test"));

        assertFalse(out.contains("alice-"), "no credential of the original caller may remain: " + out);
        assertTrue(out.contains("Cookie: sid=bob-cookie\r\n"));
        assertTrue(out.endsWith("\r\n\r\n"));
    }

    @Test
    void aBodyIsSentByteForByteAndStillMatchesItsContentLength() {
        String body = "{\"accountId\":5001,\"note\":\"line1\\nline2\"}";
        String req = "POST /api/statements/search HTTP/1.1\r\n"
                + "Host: bank.test\r\n"
                + "Content-Type: application/json\r\n"
                + "Content-Length: " + body.length() + "\r\n"
                + "Authorization: " + ALICE + "\r\n"
                + "\r\n"
                + body;
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(req), session("Authorization", BOB), "bank.test"));

        int sep = out.indexOf("\r\n\r\n");
        assertTrue(sep > 0);
        assertEquals(body, out.substring(sep + 4), "the body must not gain or lose a single byte");
        assertTrue(out.contains("Content-Length: " + body.length() + "\r\n"));
        assertTrue(out.contains("Authorization: " + BOB + "\r\n"));
    }

    @Test
    void textInTheBodyThatLooksLikeACredentialHeaderIsLeftAlone() {
        String body = "note=first\r\nAuthorization: this is body text\r\nCookie: also body text";
        String req = "POST /api/notes HTTP/1.1\r\n"
                + "Host: bank.test\r\n"
                + "Content-Type: text/plain\r\n"
                + "Content-Length: " + body.length() + "\r\n"
                + "Authorization: " + ALICE + "\r\n"
                + "\r\n"
                + body;
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(req), session("Authorization", BOB), "bank.test"));

        assertEquals(body, out.substring(out.indexOf("\r\n\r\n") + 4));
    }

    @Test
    void aTokenValueCannotSmuggleInAnotherHeaderOrEndTheHeadersEarly() {
        UserSession evil = session("Authorization", "Bearer x\r\nX-Injected: 1\r\n\r\nGET /admin HTTP/1.1");
        String out = text(tester(mock(IBurpExtenderCallbacks.class)).applySession(bytes(GET_AS_ALICE), evil, "bank.test"));

        assertFalse(out.contains("\r\nX-Injected:"), "a CR/LF in a token must not start a new header line");
        assertEquals(1, count(out, "\r\n\r\n"), "a token must not be able to end the header block");
        assertTrue(out.endsWith("\r\n\r\n"));
    }

    @Test
    void aTokenNameCannotSmuggleInAnotherHeaderEither() {
        UserSession evil = session("X-Token\r\nX-Injected: 1\r\nX-Other", "v");
        String out = text(tester(mock(IBurpExtenderCallbacks.class)).applySession(bytes(GET_AS_ALICE), evil, "bank.test"));

        assertFalse(out.contains("\r\nX-Injected:"), "a CR/LF in a header name must not start a new header line");
        assertEquals(1, count(out, "\r\n\r\n"));
    }

    @Test
    void anAnonymousReplayHasNoCredentialsAndIsStillAWellFormedRequest() {
        String out = text(tester(mock(IBurpExtenderCallbacks.class)).applySession(bytes(GET_AS_ALICE), session(), "bank.test"));

        assertFalse(out.toLowerCase(java.util.Locale.ROOT).contains("authorization:"), "anonymous means no token at all");
        assertTrue(out.endsWith("\r\n\r\n"));
        assertEquals("GET /api/accounts/5001/transactions HTTP/1.1\r\nHost: bank.test\r\nUser-Agent: Mozilla/5.0\r\n"
                + "Accept: application/json\r\n\r\n", out);
    }

    @Test
    void whatReplayAsHandsToBurpIsTheWellFormedSwappedRequest() {
        IBurpExtenderCallbacks cb = mock(IBurpExtenderCallbacks.class);
        IHttpRequestResponse base = mock(IHttpRequestResponse.class);
        IHttpService svc = mock(IHttpService.class);
        when(base.getRequest()).thenReturn(bytes(GET_AS_ALICE));
        when(base.getHttpService()).thenReturn(svc);
        when(svc.getHost()).thenReturn("bank.test");

        tester(cb).replayAs(base, session("Authorization", BOB));

        ArgumentCaptor<byte[]> sent = ArgumentCaptor.forClass(byte[].class);
        verify(cb).makeHttpRequest(eq(svc), sent.capture());
        String out = text(sent.getValue());
        assertTrue(out.endsWith("\r\n\r\n"), "the request Burp is asked to send must be complete");
        assertTrue(out.contains("Authorization: " + BOB + "\r\n"));
        assertFalse(out.contains("alice-token"));
    }

    @Test
    void aRequestThatArrivesWithoutItsBlankLineIsCompletedNotPassedOnBroken() {
        String broken = "GET /api/me HTTP/1.1\r\nHost: bank.test\r\nAuthorization: " + ALICE + "\r\n";
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(broken), session("Authorization", BOB), "bank.test"));

        assertEquals("GET /api/me HTTP/1.1\r\nAuthorization: " + BOB + "\r\nHost: bank.test\r\n\r\n", out);
    }

    /** The swap must not depend on the session's token map being mutable or ordered in a special way. */
    @Test
    void severalTokensAreAllApplied() {
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("Authorization", BOB);
        expected.put("X-Api-Key", "bob-api-key");
        String out = text(tester(mock(IBurpExtenderCallbacks.class))
                .applySession(bytes(GET_AS_ALICE), session("Authorization", BOB, "X-Api-Key", "bob-api-key"), "bank.test"));

        for (Map.Entry<String, String> e : expected.entrySet()) {
            assertTrue(out.contains(e.getKey() + ": " + e.getValue() + "\r\n"), "missing " + e.getKey());
        }
        assertTrue(out.endsWith("\r\n\r\n"));
    }
}
