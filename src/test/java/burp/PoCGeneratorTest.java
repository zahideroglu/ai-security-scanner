package burp;

import burp.report.ReproStep;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/** The reproduction note is built from recorded evidence only: no credentials, no attack payloads. */
class PoCGeneratorTest {

    private static final String[] ATTACK_STRINGS = {
            "UNION SELECT", "' OR '1'='1", "<script>alert", "attacker.com", "ysoserial", "/etc/passwd",
            "169.254.169.254", "; whoami", "PAYLOAD_HERE"};

    private static byte[] req(String path, String cookie) {
        return ("GET " + path + " HTTP/1.1\r\nHost: bank.example\r\nCookie: JSESSIONID=" + cookie
                + "\r\nAuthorization: Bearer tok-" + cookie + "\r\n\r\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] resp(int status) {
        return ("HTTP/1.1 " + status + " X\r\nContent-Type: application/json\r\n\r\n{}").getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void noteForAnIdorFindingListsTheRecordedRequestsWithoutCredentials() {
        Finding f = new Finding("IDOR", "High", 0.9, "another customer's account was returned",
                "https://bank.example/api/accounts/42", "foreign e-mail in the response", "exp", "enforce ownership");
        f.addReproStep(ReproStep.own(req("/api/accounts/41", "OWNSECRET1"), resp(200), "bank.example", 443, true, "GET /api/accounts/41"));
        f.addReproStep(ReproStep.attack(req("/api/accounts/42", "OWNSECRET1"), resp(200), "bank.example", 443, true, "id → 42"));
        f.addReproStep(ReproStep.control(req("/api/accounts/2147483646", "OWNSECRET1"), resp(404), "bank.example", 443, true, "2147483646"));

        String note = PoCGenerator.buildReproductionNote(f, null);

        assertTrue(note.contains("GET /api/accounts/42 HTTP/1.1"), "the attack request is shown");
        assertTrue(note.contains("GET /api/accounts/2147483646 HTTP/1.1"), "the control is shown");
        assertTrue(note.contains("HTTP/1.1 404"), "what each request was answered with");
        assertFalse(note.contains("OWNSECRET1"), "no session cookie or bearer token may appear in a note");
        assertTrue(note.contains("JSESSIONID=<redacted>"));
        assertTrue(note.contains("Authorization: Bearer <redacted>"));
        assertTrue(note.contains("enforce ownership"), "remediation carried over");
    }

    @Test
    void noFindingClassGetsAGenericAttackTemplate() {
        for (String type : new String[]{"SQL Injection", "Cross-Site Scripting (XSS)", "XXE", "SSRF",
                "Command Injection", "Remote Code Execution", "LFI / File Inclusion", "Insecure Deserialization",
                "CSRF", "IDOR", "Broken Access Control", "Something else"}) {
            Finding f = new Finding(type, "High", 0.9, "observed behaviour", "https://t.example/x?id=1",
                    "evidence text", "exp", "fix it");
            f.setHttpRequest("GET /x?id=1 HTTP/1.1\r\nHost: t.example\r\nCookie: sid=abc123\r\n\r\n");
            String note = PoCGenerator.buildReproductionNote(f, null);
            for (String attack : ATTACK_STRINGS) {
                assertFalse(note.contains(attack), type + " note must not contain \"" + attack + "\"");
            }
            assertFalse(note.contains("abc123"), type + ": credential leaked into the note");
            assertTrue(note.contains("GET /x?id=1 HTTP/1.1"), type + ": the recorded request is shown as recorded");
        }
    }

    @Test
    void aFindingWithNoRecordedRequestSaysSoInsteadOfInventingOne() {
        Finding f = new Finding("Missing Security Headers", "Low", 0.9, "d", "https://t.example/", "e", "x", "r");
        String note = PoCGenerator.buildReproductionNote(f, null);
        assertFalse(note.contains("```http"), "nothing to show, nothing made up");
    }

    @Test
    void withoutAnAiClientTheNoteIsDeterministic() {
        PoCGenerator.initialize(null, null, null);
        Finding f = new Finding("IDOR", "High", 0.9, "d", "https://t.example/a/1", "e", "x", "r");
        f.setHttpRequest("GET /a/1 HTTP/1.1\r\nHost: t.example\r\n\r\n");
        assertEquals(PoCGenerator.buildReproductionNote(f, null), PoCGenerator.generatePoC(f, null, null));
    }
}
