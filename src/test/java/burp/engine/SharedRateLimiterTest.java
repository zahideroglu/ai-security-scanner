package burp.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SharedRateLimiterTest {

    private static final String HOST = "t.example";
    private static final String APP_DENIAL = "{\"error\":\"access denied\",\"message\":\"You do not have permission to access this resource\"}";
    private static final String WAF_PAGE = "<html><body>The requested URL was rejected. Please consult with your administrator. Your support ID is: 123</body></html>";

    @Test
    void anApplications403IsNotAWafSignal() {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        for (int i = 0; i < 25; i++) {
            assertFalse(rl.noteResult(HOST, 403, 40, APP_DENIAL), "a correct authorization denial must never trip the breaker");
            assertFalse(rl.noteResult(HOST, 404, 40, "{\"error\":\"not found\"}"));
            assertFalse(rl.noteResult(HOST, 401, 40, ""));
        }
        assertFalse(rl.isHostBlocked(HOST));
    }

    @Test
    void droppedRequestsTripTheHost() {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        assertFalse(rl.noteResult(HOST, 0, 0, null));
        assertFalse(rl.noteResult(HOST, 0, 0, null));
        assertTrue(rl.noteResult(HOST, 0, 0, null), "third consecutive drop trips");
        assertTrue(rl.isHostBlocked(HOST));
        assertFalse(rl.isHostBlocked("other.example"), "the breaker is per host");
    }

    @Test
    void aWafBlockPageCountsWhateverItsStatus() {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        rl.noteResult(HOST, 403, 30, WAF_PAGE);
        rl.noteResult(HOST, 200, 30, WAF_PAGE);
        assertTrue(rl.noteResult(HOST, 403, 30, WAF_PAGE));
        assertTrue(rl.isHostBlocked(HOST));
    }

    @Test
    void healthyTrafficDecaysTheCounter() {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        rl.noteResult(HOST, 429, 10, "");
        rl.noteResult(HOST, 200, 10, "ok");   // decay
        rl.noteResult(HOST, 429, 10, "");
        rl.noteResult(HOST, 200, 10, "ok");   // decay
        assertFalse(rl.noteResult(HOST, 429, 10, ""), "isolated blips never accumulate to a trip");
        assertFalse(rl.isHostBlocked(HOST));
    }

    @Test
    void afterTheCoolDownAReTripNeedsFreshEvidence() throws Exception {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        rl.wafCooldownNanos = 2_000_000L; // 2 ms
        rl.noteResult(HOST, 0, 0, null);
        rl.noteResult(HOST, 0, 0, null);
        assertTrue(rl.noteResult(HOST, 0, 0, null));
        Thread.sleep(20);
        assertFalse(rl.isHostBlocked(HOST), "cool-down elapsed");
        assertFalse(rl.noteResult(HOST, 0, 0, null), "a single signal after the cool-down must not re-trip");
        assertFalse(rl.isHostBlocked(HOST));
    }

    @Test
    void anInterruptedWaitDoesNotLetTheRequestThrough() {
        SharedRateLimiter rl = new SharedRateLimiter(6000, 100);
        Thread.currentThread().interrupt();
        try {
            assertThrows(java.util.concurrent.CancellationException.class, rl::acquire);
        } finally {
            Thread.interrupted(); // clear the flag for the rest of the suite
        }
    }

    @Test
    void limitsCanBeChangedWhileRunning() {
        SharedRateLimiter rl = new SharedRateLimiter(100, 3);
        assertEquals(100, rl.maxPerMinute());
        rl.reconfigure(40, 2);
        assertEquals(40, rl.maxPerMinute());
        rl.reconfigure(0, 0);
        assertEquals(40, rl.maxPerMinute(), "non-positive values keep the current setting");
    }
}
