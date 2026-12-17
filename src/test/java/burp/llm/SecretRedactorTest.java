package burp.llm;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecretRedactorTest {

    private static final String JWT =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

    @Test
    void masksAuthorizationButKeepsScheme() {
        SecretRedactor r = new SecretRedactor();
        String out = r.redact("GET /api HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer abc123secretvalue\r\n\r\n");
        assertTrue(out.contains("Authorization: Bearer [[REDACTED_AUTH_1]]"), out);
        assertFalse(out.contains("abc123secretvalue"));
        assertTrue(out.contains("Host: shop.test"));
    }

    @Test
    void masksCookieValuesButKeepsNamesAndAttributes() {
        SecretRedactor r = new SecretRedactor();
        String out = r.redact("Set-Cookie: session=s3cr3t; Path=/; HttpOnly\nCookie: a=1; b=two");
        assertTrue(out.contains("session=[[REDACTED_COOKIE_1]]; Path=/; HttpOnly"), out);
        assertTrue(out.contains("a=[[REDACTED_COOKIE_2]]; b=[[REDACTED_COOKIE_3]]"), out);
        assertFalse(out.contains("s3cr3t"));
    }

    @Test
    void sameValueGetsSamePlaceholderAndRoundTrips() {
        SecretRedactor r = new SecretRedactor();
        String text = "first " + JWT + " second " + JWT;
        String masked = r.redact(text);
        assertFalse(masked.contains(JWT));
        assertEquals(2, masked.split("\\[\\[REDACTED_JWT_1]]", -1).length - 1);
        assertEquals(1, r.maskedCount());
        assertEquals(text, r.restore(masked));
    }

    @Test
    void restoresValuesInsideModelAnswer() {
        SecretRedactor r = new SecretRedactor();
        r.redact("Authorization: Bearer tok_live_ABCDEFG");
        String answer = "{\"action\":\"raw_request\",\"request\":\"GET / HTTP/1.1\\r\\nAuthorization: Bearer [[REDACTED_AUTH_1]]\"}";
        assertTrue(r.restore(answer).contains("Bearer tok_live_ABCDEFG"));
    }

    @Test
    void masksApiKeysIbanValidTcknAndLuhnCards() {
        SecretRedactor r = new SecretRedactor();
        String out = r.redact("key=sk-proj-abcdefghijklmnop1234 iban=TR33 0006 1005 1978 6457 8413 26 "
                + "tckn=10000000146 card=4111 1111 1111 1111");
        assertTrue(out.contains("[[REDACTED_APIKEY_1]]"), out);
        assertTrue(out.contains("[[REDACTED_IBAN_1]]"), out);
        assertTrue(out.contains("[[REDACTED_TCKN_1]]"), out);
        assertTrue(out.contains("[[REDACTED_CARD_1]]"), out);
    }

    @Test
    void leavesOrdinaryNumbersAlone() {
        SecretRedactor r = new SecretRedactor();
        // 11 digits failing the national-ID checksum, and 16 digits failing Luhn.
        String text = "order=12345678901 ts=4111111111111112 len=1024";
        assertEquals(text, r.redact(text));
        assertEquals(0, r.maskedCount());
    }

    @Test
    void tcknChecksum() {
        assertTrue(SecretRedactor.isValidTckn("10000000146"));
        assertFalse(SecretRedactor.isValidTckn("10000000147"));
        assertFalse(SecretRedactor.isValidTckn("01234567890"));
    }

    @Test
    void nullAndEmptyAreSafe() {
        SecretRedactor r = new SecretRedactor();
        assertNull(r.redact(null));
        assertEquals("", r.redact(""));
        assertEquals("no secrets", r.restore("no secrets"));
    }
}
