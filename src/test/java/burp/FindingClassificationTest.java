package burp;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/** Classification must not depend on the JVM's default locale, nor on substrings of unrelated words. */
class FindingClassificationTest {

    private Locale saved;

    @BeforeEach void rememberLocale() { saved = Locale.getDefault(); }
    @AfterEach  void restoreLocale()  { Locale.setDefault(saved); }

    private static Finding f(String type, String sev, String desc, String evidence) {
        return new Finding(type, sev, 0.9, desc, "https://t.example/api/x", evidence, "exp", "rem");
    }

    @Test
    void idorIsClassifiedTheSameUnderTurkishAndEnglishLocales() {
        for (Locale loc : new Locale[]{Locale.US, new Locale("tr", "TR")}) {
            Locale.setDefault(loc);
            Finding idor = f("IDOR", "High", "swapped id", "ev");
            assertEquals("CWE-639", idor.getCweId(), loc.toString());
            assertEquals("A01:2021 - Broken Access Control", idor.getOwaspCategory(), loc.toString());
            assertEquals(6.5, idor.getCvssScore(), 0.001, loc.toString());
            assertEquals("P2", idor.getPriority(), loc.toString());
        }
    }

    @Test
    void theWholeAccessControlFamilyGetsAccessControlMetadata() {
        for (String type : new String[]{"BOLA (Ground-Truth)", "BOLA (Chain)", "Horizontal Access (BOLA)",
                "Write-IDOR / BOLA (PUT)"}) {
            Finding x = f(type, "High", "d", "e");
            assertEquals("CWE-639", x.getCweId(), type);
            assertEquals("A01:2021 - Broken Access Control", x.getOwaspCategory(), type);
        }
        assertEquals(8.1, f("Write-IDOR / BOLA (PUT)", "Critical", "d", "e").getCvssScore(), 0.001);
        Finding bac = f("Broken Access Control", "High", "d", "e");
        assertEquals("CWE-285", bac.getCweId());
        assertEquals("A01:2021 - Broken Access Control", bac.getOwaspCategory());
        assertEquals("CWE-915", f("Mass Assignment", "High", "d", "e").getCweId());
    }

    @Test
    void bruteForceIsNotRemoteCodeExecution() {
        Finding bf = f("Missing Brute-Force Protection", "Low", "No lockout after 8 attempts.", "e");
        assertEquals(3.0, bf.getCvssScore(), 0.001, "'force' contains 'rce' — it must not score as RCE");
        assertEquals("P3", bf.getPriority());
        assertEquals("CWE-307", bf.getCweId());
        assertEquals(9.8, f("RCE", "Critical", "d", "e").getCvssScore(), 0.001);
        assertEquals(9.8, f("Remote Code Execution", "Critical", "d", "e").getCvssScore(), 0.001);
    }

    @Test
    void aFrameworkFindingIsNotRetitledAsClickjacking() {
        Finding ai = f("AI Application Framework Exposure", "High", "Langflow detected", "GET /api/v1/version");
        assertEquals("AI Application Framework Exposure", ai.getType());
    }

    @Test
    void quotingAHeaderInEvidenceDoesNotRetitleAnAccessControlFinding() {
        Finding idor = f("IDOR", "High", "Response headers: content-security-policy: default-src 'self'",
                "x-frame-options: DENY\nstrict-transport-security: max-age=1");
        assertEquals("IDOR", idor.getType());
    }

    @Test
    void headerFindingsAreStillSpecialised() {
        assertEquals("Missing or Weak Content-Security-Policy (CSP) Header",
                f("Missing Security Headers", "Low", "content-security-policy is absent", "e").getType());
        assertEquals("Missing X-Frame-Options Header (Clickjacking Risk)",
                f("Clickjacking", "Low", "d", "e").getType());
        assertEquals("Missing HTTP Strict-Transport-Security (HSTS) Header",
                f("Security Misconfiguration", "Low", "d", "strict-transport-security missing").getType());
    }

    @Test
    void highSeverityJwtAndCaptchaAreNotScoredAsHygieneNotes() {
        assertEquals(7.4, f("JWT alg=none accepted", "High", "d", "e").getCvssScore(), 0.001);
        assertEquals(4.3, f("JWT weak configuration", "Low", "d", "e").getCvssScore(), 0.001);
        assertEquals(7.5, f("CAPTCHA Bypass", "High", "d", "e").getCvssScore(), 0.001);
    }
}
