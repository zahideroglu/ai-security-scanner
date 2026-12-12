package burp.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RedactorTest {

    private static final String JWT =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    @Test
    void stripsCredentialValuesButKeepsTheShape() {
        String req = "GET /api/accounts/42?token=abc123&page=2 HTTP/1.1\r\n"
                + "Host: bank.example\r\n"
                + "Authorization: Bearer " + JWT + "\r\n"
                + "Cookie: JSESSIONID=DEADBEEF1234; theme=dark\r\n"
                + "X-Api-Key: sk-live-9f8e7d\r\n"
                + "Accept: application/json\r\n\r\n";
        String out = Redactor.redactHttp(req);

        assertFalse(out.contains("DEADBEEF1234"), out);
        assertFalse(out.contains("sk-live-9f8e7d"), out);
        assertFalse(out.contains("abc123"), out);
        assertFalse(out.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"), out);

        assertTrue(out.contains("Authorization: Bearer <redacted>"), out);
        assertTrue(out.contains("Cookie: JSESSIONID=<redacted>; theme=<redacted>"), out);
        assertTrue(out.contains("X-Api-Key: <redacted>"), out);
        assertTrue(out.contains("GET /api/accounts/42?token=<redacted>&page=2 HTTP/1.1"), out);
        assertTrue(out.contains("Host: bank.example"), "non-secret headers untouched");
        assertTrue(out.contains("Accept: application/json"));
    }

    @Test
    void stripsSecretsInJsonAndFormBodiesAndSetCookie() {
        String json = "{\"UserName\":\"alice\",\"Password\":\"hunter2\",\"sessionToken\":\"tok-1\",\"amount\":10}";
        String outJson = Redactor.redactHttp(json);
        assertEquals("{\"UserName\":\"alice\",\"Password\":\"<redacted>\",\"sessionToken\":\"<redacted>\",\"amount\":10}", outJson);

        assertEquals("user=alice&password=<redacted>&remember=1",
                Redactor.redactHttp("user=alice&password=hunter2&remember=1"));

        String resp = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=XYZ987; Path=/; HttpOnly\r\n\r\n{\"email\":\"bob@x.example\"}";
        String outResp = Redactor.redactHttp(resp);
        assertTrue(outResp.contains("Set-Cookie: sid=<redacted>; Path=/; HttpOnly"), outResp);
        assertTrue(outResp.contains("bob@x.example"), "returned owner data is evidence, not a credential");
    }

    @Test
    void nullAndEmptyPassThrough() {
        assertNull(Redactor.redactHttp(null));
        assertEquals("", Redactor.redactHttp(""));
    }
}
