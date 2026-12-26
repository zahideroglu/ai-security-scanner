package burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BurpProjectTest {
    @Test void theProjectNameComesFromTheWindowTitle() {
        assertEquals("Temporary Project", BurpProject.fromTitle("Burp Suite Community Edition v2025.11.6 - Temporary Project"));
        assertEquals("Acme", BurpProject.fromTitle("Burp Suite Professional v2025.1.1 - Acme - licensed to Test User [single user license]"));
        assertEquals("Acme - web - 2", BurpProject.fromTitle("Burp Suite Professional v2025.1 - Acme - web - 2 - Licensed to X"));
        assertEquals("x", BurpProject.fromTitle("Burp Suite Professional v2026.1 beta - x - licensed to X"));
    }
    @Test void otherWindowsAreNotAProject() {
        for (String t : new String[]{null, "", "Burp Suite Professional", "Burp Suite Professional v2025.1", "Settings", "Acme - notes"}) {
            assertNull(BurpProject.fromTitle(t), t);
        }
    }
}
