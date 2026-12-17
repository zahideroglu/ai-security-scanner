package burp.llm;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class ExplorePromptsTest {

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static final String JWT = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "."
            + b64("{\"sub\":\"1042\",\"role\":\"user\"}") + ".c2lnbmF0dXJlLXNlY3JldA";

    private static final String REQUEST = "GET /api/accounts/1042 HTTP/1.1\r\n"
            + "Host: app.example.test\r\n"
            + "Authorization: Bearer " + JWT + "\r\n"
            + "Cookie: sid=abc123secret\r\n\r\n";

    @Test
    void selectedJwtIsDecodedWithoutSignature() {
        String decoded = ExplorePrompts.decodeJwt("token=" + JWT + "&x=1");
        assertTrue(decoded.contains("\"alg\":\"HS256\""));
        assertTrue(decoded.contains("\"role\":\"user\""));
        assertFalse(decoded.contains("c2lnbmF0dXJlLXNlY3JldA"));
    }

    @Test
    void notAJwtGivesEmpty() {
        assertEquals("", ExplorePrompts.decodeJwt("hello world"));
        assertEquals("", ExplorePrompts.decodeJwt(null));
        assertEquals("", ExplorePrompts.decodeJwt("eyJhbGciOi.eyJzdWIiOi.!!"));
    }

    @Test
    void explainKeepsSelectionButRedactsSurroundingCredentials() {
        ExplorePrompts.Prompt p = ExplorePrompts.explainSelection("/api/accounts/1042", true, REQUEST, true);
        assertTrue(p.user.contains("/api/accounts/1042"));
        assertFalse(p.user.contains("abc123secret"), "cookie value must not reach the prompt");
        assertFalse(p.user.contains("c2lnbmF0dXJlLXNlY3JldA"), "bearer token must not reach the prompt");
        assertTrue(p.system.contains("Turkish"));
        assertTrue(p.system.contains("cannot send any traffic"));
    }

    @Test
    void explainSelectionOfAJwtAddsDecodedClaims() {
        ExplorePrompts.Prompt p = ExplorePrompts.explainSelection(JWT, true, REQUEST, false);
        assertTrue(p.user.contains("\"sub\":\"1042\""));
        assertTrue(p.system.contains("English"));
    }

    @Test
    void exploreRequestRedactsAndIncludesResponse() {
        ExplorePrompts.Prompt p = ExplorePrompts.exploreRequest(REQUEST,
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=newsecret; Path=/\r\n\r\n{\"id\":1042}", false);
        assertTrue(p.user.contains("GET /api/accounts/1042"));
        assertTrue(p.user.contains("{\"id\":1042}"));
        assertFalse(p.user.contains("abc123secret"));
        assertFalse(p.user.contains("newsecret"));
        assertTrue(p.system.contains("Repeater"));
    }

    @Test
    void exploreIssueStripsHtmlAndCarriesFields() {
        ExplorePrompts.Prompt p = ExplorePrompts.exploreIssue("SQL injection", "High", "Firm",
                "https://app.example.test/item?id=1", "The <b>id</b> parameter appears to be vulnerable.<br>Payload: &lt;x&gt;",
                REQUEST, "", true);
        assertTrue(p.user.contains("Name: SQL injection"));
        assertTrue(p.user.contains("The id parameter appears to be vulnerable."));
        assertTrue(p.user.contains("Payload: <x>"));
        assertFalse(p.user.contains("<b>"));
        assertFalse(p.user.contains("Evidence response"));
    }

    @Test
    void longMessagesAreCut() {
        StringBuilder big = new StringBuilder("POST /upload HTTP/1.1\r\nHost: a\r\n\r\n");
        for (int i = 0; i < 20000; i++) big.append('A');
        ExplorePrompts.Prompt p = ExplorePrompts.exploreRequest(big.toString(), "", true);
        assertTrue(p.user.contains("more characters not shown"));
        assertTrue(p.user.length() < ExplorePrompts.MAX_MESSAGE_CHARS + 500);
    }
}
