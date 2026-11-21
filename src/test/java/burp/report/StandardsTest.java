package burp.report;

import burp.Finding;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class StandardsTest {

    private static final String READ_OBJECT = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N";
    private static final String RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

    private static Finding f(String type, String sev, String desc) {
        return new Finding(type, sev, 0.9, desc, "https://t.example/x", "ev", "exp", "rem");
    }

    @Test
    void theDescriptionNeverChangesTheClass() {
        // "resource" / "enforced" contain "rce"; the description is localized, so it must not be classified on.
        Finding a = f("IDOR", "High", "The resource id in the path was swapped; ownership is not enforced.");
        Finding b = f("IDOR", "High", "Yoldaki id değiştirildi ve başka bir nesne döndü.");
        assertEquals(READ_OBJECT, Standards.cvssVector(a));
        assertEquals(Standards.cvssVector(a), Standards.cvssVector(b), "vector must not depend on UI language");
        assertEquals("API1:2023 - Broken Object Level Authorization", Standards.owaspApi(a));
        assertEquals("WSTG-ATHZ-04", Standards.wstg(a));
    }

    @Test
    void bruteForceIsNotRce() {
        Finding bf = f("Missing Brute-Force Protection", "Low", "d");
        assertNotEquals(RCE, Standards.cvssVector(bf));
        assertEquals("API2:2023 - Broken Authentication", Standards.owaspApi(bf));
        assertEquals(RCE, Standards.cvssVector(f("RCE", "Critical", "d")));
    }

    @Test
    void accessControlFamilyMapping() {
        assertEquals("API1:2023 - Broken Object Level Authorization", Standards.owaspApi(f("BOLA (Ground-Truth)", "High", "d")));
        assertEquals("API5:2023 - Broken Function Level Authorization", Standards.owaspApi(f("Broken Access Control", "High", "d")));
        assertEquals("API3:2023 - Broken Object Property Level Authorization", Standards.owaspApi(f("Mass Assignment", "High", "d")));
        assertEquals("WSTG-ATHZ-03", Standards.wstg(f("Vertical Privilege Escalation", "High", "d")));
        assertEquals("API9:2023 - Improper Inventory Management",
                Standards.owaspApi(f("AI Application Framework Exposure", "High", "Langflow")));
    }
}
