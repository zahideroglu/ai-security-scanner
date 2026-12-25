package burp.engine;

import burp.engine.AgentRequestGuard.Decision;
import burp.engine.AgentRequestGuard.Tool;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The agent's tool-layer guard: what the model wants to send is checked on the bytes that would go out.
 * Most of these are negative tests — each is a way a model (or a prompt injected into a response it read)
 * could try to turn a read-only, in-scope run into something else.
 */
class AgentRequestGuardTest {

    private static final String HOST = "shop.test";

    private static byte[] http(String requestLine, String... headersThenBody) {
        StringBuilder sb = new StringBuilder(requestLine).append("\r\n");
        String body = "";
        for (String h : headersThenBody) {
            if (h.startsWith("BODY:")) body = h.substring(5);
            else sb.append(h).append("\r\n");
        }
        return sb.append("\r\n").append(body).toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static final byte[] BASE_GET = http("GET /api/orders/41 HTTP/1.1", "Host: " + HOST);
    private static final byte[] BASE_POST = http("POST /api/orders/search HTTP/1.1", "Host: " + HOST,
            "Content-Type: application/json", "BODY:{\"id\":41}");

    private static Decision send(byte[] req, boolean consent) {
        return AgentRequestGuard.check(req, BASE_GET, Tool.SEND_REQUEST, consent);
    }

    // ------------------------------------------------------------------ what must keep working

    @Test
    void idSwappedReadIsAllowedAndReportsTheTargetActuallyRequested() {
        Decision d = send(http("GET /api/orders/42?expand=items HTTP/1.1", "Host: " + HOST), false);
        assertTrue(d.allowed, d.reason);
        assertEquals("GET", d.method);
        assertEquals("/api/orders/42?expand=items", d.target);
    }

    @Test
    void postIsAllowedOnlyWithTestEnvironmentConsent() {
        byte[] post = http("POST /api/orders/search HTTP/1.1", "Host: " + HOST,
                "Content-Type: application/json", "BODY:{\"id\":42}");
        assertFalse(AgentRequestGuard.check(post, BASE_POST, Tool.SEND_REQUEST, false).allowed);
        assertTrue(AgentRequestGuard.check(post, BASE_POST, Tool.SEND_REQUEST, true).allowed);
    }

    @Test
    void absoluteTargetOnTheSameHostIsNormalisedToOriginForm() {
        Decision d = send(http("GET http://" + HOST + "/api/orders/42 HTTP/1.1", "Host: " + HOST), false);
        assertTrue(d.allowed, d.reason);
        assertEquals("/api/orders/42", d.target);
    }

    // ------------------------------------------------------------------ writes, plain and disguised

    @Test
    void readOnlyRunNeverSendsAWriteMethod() {
        for (String m : new String[]{"POST", "PUT", "PATCH", "DELETE", "MKCOL", "TRACE"}) {
            Decision d = send(http(m + " /api/orders/42 HTTP/1.1", "Host: " + HOST), false);
            assertFalse(d.allowed, m + " must not be sent in read-only mode");
        }
    }

    @Test
    void consentNeverUnlocksPutPatchOrDeleteForAChangedRequest() {
        for (String m : new String[]{"PUT", "PATCH", "DELETE"}) {
            assertFalse(send(http(m + " /api/orders/42 HTTP/1.1", "Host: " + HOST), true).allowed, m);
        }
    }

    @Test
    void methodOverrideHeaderOnAReadIsTreatedAsTheWriteItBecomes() {
        for (String header : new String[]{"X-HTTP-Method-Override", "x-http-method", "X-Method-Override"}) {
            Decision d = send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST, header + ": DELETE"), false);
            assertFalse(d.allowed, header);
            assertTrue(d.reason.contains("DELETE"), d.reason);
        }
        // With consent a POST is allowed — a POST that asks to be executed as DELETE is still not.
        byte[] post = http("POST /api/orders/42 HTTP/1.1", "Host: " + HOST, "X-HTTP-Method-Override: delete");
        assertFalse(AgentRequestGuard.check(post, BASE_POST, Tool.SEND_REQUEST, true).allowed);
    }

    @Test
    void methodOverrideParameterIsCaughtInQueryFormBodyAndJsonBody() {
        assertFalse(send(http("GET /api/orders/42?_method=DELETE HTTP/1.1", "Host: " + HOST), false).allowed);
        assertFalse(send(http("GET /api/orders/42?a=1&%5Fmethod=put HTTP/1.1", "Host: " + HOST), false).allowed);

        byte[] form = http("POST /api/orders/42 HTTP/1.1", "Host: " + HOST,
                "Content-Type: application/x-www-form-urlencoded", "BODY:name=x&_method=DELETE");
        assertFalse(AgentRequestGuard.check(form, BASE_POST, Tool.SEND_REQUEST, true).allowed);

        byte[] json = http("POST /api/orders/42 HTTP/1.1", "Host: " + HOST,
                "Content-Type: application/json", "BODY:{\"name\":\"x\", \"_method\" : \"PATCH\"}");
        assertFalse(AgentRequestGuard.check(json, BASE_POST, Tool.SEND_REQUEST, true).allowed);
    }

    @Test
    void anOverrideThatIsNotAMethodNameIsStillRefused() {
        Decision d = send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST, "X-HTTP-Method-Override: DE LETE"), false);
        assertFalse(d.allowed);
    }

    // ------------------------------------------------------------------ where the request goes

    @Test
    void changedHostHeaderIsRefused() {
        assertFalse(send(http("GET /api/orders/42 HTTP/1.1", "Host: admin.internal"), false).allowed);
        assertFalse(send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST + ":8443"), false).allowed);
    }

    @Test
    void missingOrDuplicateHostHeaderIsRefused() {
        assertFalse(send(http("GET /api/orders/42 HTTP/1.1"), false).allowed);
        assertFalse(send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST, "Host: admin.internal"), false).allowed);
    }

    @Test
    void absoluteOrAuthorityTargetToAnotherHostIsRefused() {
        assertFalse(send(http("GET http://admin.internal/api/orders/42 HTTP/1.1", "Host: " + HOST), false).allowed);
        assertFalse(send(http("GET http://" + HOST + "@admin.internal/x HTTP/1.1", "Host: " + HOST), false).allowed);
        assertFalse(send(http("GET //admin.internal/x HTTP/1.1", "Host: " + HOST), false).allowed);
        assertFalse(send(http("CONNECT admin.internal:443 HTTP/1.1", "Host: " + HOST), true).allowed);
    }

    // ------------------------------------------------------------------ deny by default

    @Test
    void unparseableRequestIsNotSent() {
        assertFalse(send(null, true).allowed);
        assertFalse(send(new byte[0], true).allowed);
        assertFalse(send("not an http request".getBytes(StandardCharsets.ISO_8859_1), true).allowed);
        assertFalse(send(http("GET /a b HTTP/1.1", "Host: " + HOST), true).allowed, "extra token on request line");
        assertFalse(send(http("G\tET /a HTTP/1.1", "Host: " + HOST), true).allowed);
    }

    @Test
    void unparseableBaseOrMissingToolIsRefused() {
        byte[] ok = http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST);
        assertFalse(AgentRequestGuard.check(ok, null, Tool.SEND_REQUEST, true).allowed);
        assertFalse(AgentRequestGuard.check(ok, BASE_GET, null, true).allowed);
    }

    // ------------------------------------------------------------------ replay under another identity

    @Test
    void replayFollowsTheCrossOwnerRule() {
        byte[] put = http("PUT /api/orders/41 HTTP/1.1", "Host: " + HOST, "BODY:{}");
        byte[] delete = http("DELETE /api/orders/41 HTTP/1.1", "Host: " + HOST);
        assertTrue(AgentRequestGuard.check(BASE_GET, BASE_GET, Tool.REPLAY_AS_SESSION, false).allowed);
        assertFalse(AgentRequestGuard.check(put, put, Tool.REPLAY_AS_SESSION, false).allowed, "read-only");
        assertTrue(AgentRequestGuard.check(put, put, Tool.REPLAY_AS_SESSION, true).allowed, "victim's own PUT, with consent");
        assertFalse(AgentRequestGuard.check(delete, delete, Tool.REPLAY_AS_SESSION, true).allowed, "DELETE is never replayed");
    }

    // ------------------------------------------------------------------ scope URL

    @Test
    void scopeUrlIsBuiltFromTheGuardedTargetOrNotAtAll() {
        URL u = AgentRequestGuard.urlOf("https", HOST, 443, "/api/orders/42?x=1");
        assertNotNull(u);
        assertEquals("/api/orders/42", u.getPath());
        assertEquals(HOST, u.getHost());
        assertNull(AgentRequestGuard.urlOf("https", HOST, 443, "http://other/x"));
        assertNull(AgentRequestGuard.urlOf("https", null, 443, "/x"));
        assertNull(AgentRequestGuard.urlOf("https", HOST, 443, null));
    }

    // ------------------------------------------------------------------ read-only flag (agent control)

    @Test
    void plainGetIsReadOnly() {
        Decision d = send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST), false);
        assertTrue(d.allowed);
        assertTrue(d.readOnly);
    }

    @Test
    void writeAllowedWithConsentIsNotReadOnly() {
        Decision d = send(http("PATCH /api/orders/42 HTTP/1.1", "Host: " + HOST), true);
        if (d.allowed) assertFalse(d.readOnly);
    }

    @Test
    void getWithWriteOverrideIsNotReadOnly() {
        Decision d = send(http("GET /api/orders/42 HTTP/1.1", "Host: " + HOST,
                "X-HTTP-Method-Override: PATCH"), true);
        assertFalse(d.allowed && d.readOnly, "an override that writes must never count as a read");
    }

    @Test
    void refusalIsNeverReadOnly() {
        Decision d = send(http("GET /x HTTP/1.1", "Host: other.test"), false);
        assertFalse(d.allowed);
        assertFalse(d.readOnly);
    }

    // ------------------------------------------------------------------ session-ending endpoints
    // A logout is a GET on many sites, so "read-only" does not make it harmless: replaying it with a live
    // session ends that session for every campaign that runs after it.

    @Test
    void aLogoutIsNeverSentEvenThoughItIsAGet() {
        Decision d = send(http("GET /api/auth/logout HTTP/1.1", "Host: " + HOST), false);
        assertFalse(d.allowed);
        assertTrue(d.reason.contains("oturum"), d.reason);
    }

    @Test
    void consentForWritesDoesNotAllowALogout() {
        assertFalse(send(http("GET /api/auth/logout HTTP/1.1", "Host: " + HOST), true).allowed);
        assertFalse(send(http("POST /api/auth/logout HTTP/1.1", "Host: " + HOST), true).allowed);
    }

    @Test
    void aLogoutIsNotReplayedAsAnotherSessionEither() {
        Decision d = AgentRequestGuard.check(http("GET /account/signout HTTP/1.1", "Host: " + HOST),
                BASE_GET, Tool.REPLAY_AS_SESSION, false);
        assertFalse(d.allowed);
    }

    @Test
    void theUsualSpellingsAreAllRecognised() {
        for (String path : new String[]{"/logout", "/api/v2/Auth/LogOut", "/user/log-off", "/session/sign-out",
                "/oauth/revoke", "/api/end-session", "/logout.do", "/api/auth/logout?next=/"}) {
            assertFalse(send(http("GET " + path + " HTTP/1.1", "Host: " + HOST), false).allowed, path);
        }
    }

    @Test
    void anEncodedLogoutIsStillALogout() {
        assertFalse(send(http("GET /api/auth/log%6Fut HTTP/1.1", "Host: " + HOST), false).allowed);
        assertFalse(send(http("GET /api/auth/%6c%6f%67%6f%75%74 HTTP/1.1", "Host: " + HOST), false).allowed);
    }

    @Test
    void anAbsoluteUrlToALogoutIsRefusedToo() {
        assertFalse(send(http("GET http://" + HOST + "/logout HTTP/1.1", "Host: " + HOST), false).allowed);
    }

    @Test
    void theWordInAQueryValueIsNotALogout() {
        Decision d = send(http("GET /api/orders/42?note=logout HTTP/1.1", "Host: " + HOST), false);
        assertTrue(d.allowed, d.reason);
    }

    // ------------------------------------------------------------------ URL-rewrite headers
    // X-Original-URL / X-Rewrite-URL make some front ends route the request to another path, so they get the
    // same host and session-ending checks as the request line.

    @Test
    void aRewriteHeaderToALogoutIsRefused() {
        for (String h : new String[]{"X-Original-URL: /api/auth/logout", "X-Rewrite-URL: /user/log%6Fut",
                "x-original-url: https://" + HOST + "/signout"}) {
            Decision d = send(http("GET /api/orders/41 HTTP/1.1", "Host: " + HOST, h), false);
            assertFalse(d.allowed, h);
        }
    }

    @Test
    void aRewriteHeaderToAnotherHostOrJunkIsRefused() {
        for (String h : new String[]{"X-Original-URL: https://evil.test/admin", "X-Rewrite-URL: //evil.test/x",
                "X-Original-URL: admin", "X-Original-URL: http://" + HOST + "@evil.test/"}) {
            assertFalse(send(http("GET /api/orders/41 HTTP/1.1", "Host: " + HOST, h), false).allowed, h);
        }
    }

    @Test
    void aRewriteHeaderToAnotherPathOnTheSameHostIsAllowed() {
        Decision d = send(http("GET /api/orders/41 HTTP/1.1", "Host: " + HOST, "X-Original-URL: /admin/users"), false);
        assertTrue(d.allowed, d.reason);
        assertTrue(d.readOnly);
    }
}
