package burp.scan;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class MethodPolicyTest {

    @Test
    void safeReadsAreAlwaysAllowed() {
        for (String m : new String[]{"GET", "get", "HEAD", "OPTIONS", " Get "}) {
            assertTrue(MethodPolicy.idSwapAllowed(m, false), m);
            assertTrue(MethodPolicy.crossOwnerReplayAllowed(m, false), m);
        }
    }

    @Test
    void readOnlyModeNeverSendsAWrite() {
        for (String m : new String[]{"POST", "PUT", "PATCH", "DELETE", "MKCOL", "", null}) {
            assertFalse(MethodPolicy.idSwapAllowed(m, false), String.valueOf(m));
            assertFalse(MethodPolicy.crossOwnerReplayAllowed(m, false), String.valueOf(m));
        }
    }

    @Test
    void idSwapWithConsentAddsOnlyPost() {
        assertTrue(MethodPolicy.idSwapAllowed("POST", true));
        assertFalse(MethodPolicy.idSwapAllowed("PUT", true), "id-swapping a PUT overwrites another object");
        assertFalse(MethodPolicy.idSwapAllowed("PATCH", true));
        assertFalse(MethodPolicy.idSwapAllowed("DELETE", true), "DELETE is never sent");
    }

    @Test
    void crossOwnerReplayWithConsentAllowsPostPutPatchButNeverDelete() {
        assertTrue(MethodPolicy.crossOwnerReplayAllowed("POST", true));
        assertTrue(MethodPolicy.crossOwnerReplayAllowed("PUT", true));
        assertTrue(MethodPolicy.crossOwnerReplayAllowed("PATCH", true));
        assertFalse(MethodPolicy.crossOwnerReplayAllowed("DELETE", true));
        assertFalse(MethodPolicy.crossOwnerReplayAllowed("TRACE", true));
    }

    @Test
    void methodMatchingIgnoresTheDefaultLocale() {
        java.util.Locale saved = java.util.Locale.getDefault();
        try {
            java.util.Locale.setDefault(new java.util.Locale("tr", "TR")); // 'i'.toUpperCase() == 'İ' here
            assertTrue(MethodPolicy.isSafeRead("options"));
            assertTrue(MethodPolicy.isIdempotentWrite("patch"));
            assertFalse(MethodPolicy.crossOwnerReplayAllowed("delete", true));
        } finally {
            java.util.Locale.setDefault(saved);
        }
    }
}
