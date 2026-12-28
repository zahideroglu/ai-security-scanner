package burp.task;

import burp.Settings;
import burp.i18n.I18n;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Honest "AI configured" and the one connection check. Settings are built by hand (never
 * {@code Settings.getDefaults()}, which would read the user's secrets); every key here is a fake.
 */
class AiReadinessTest {

    private static final String FAKE_KEY = "test-key-not-real";

    private static Settings hosted(String key, String model) {
        Settings s = new Settings();
        s.setApiProvider("hosted");
        s.setHostedVendor("openai");
        s.setApiUrl("https://api.openai.com/v1");
        s.setApiKey(key);
        s.setModel(model);
        s.setTimeout(5);
        return s;
    }

    private static Settings local(String url, String model) {
        Settings s = new Settings();
        s.setApiProvider("local");
        s.setLocalApiUrl(url);
        s.setLocalModel(model);
        s.setLocalApiKey("");
        s.setTimeout(5);
        return s;
    }

    // ------------------------------------------------------------------ configured or not

    @Test
    void aHostedProviderWithoutAKeyIsNotConfiguredAndTheKeyIsNamedAsMissing() {
        AiReadiness.Config c = AiReadiness.assess(hosted("", "gpt-4o-mini"));
        assertFalse(c.configured());
        assertEquals(EnumSet.of(AiReadiness.Piece.KEY), c.missing);
        // the default URL alone used to count as "configured"
        assertFalse(AiReadiness.assess(hosted(null, "gpt-4o-mini")).configured());
        assertFalse(AiReadiness.assess(hosted("   ", "gpt-4o-mini")).configured());
    }

    @Test
    void aHostedProviderWithKeyUrlAndModelIsConfigured() {
        assertTrue(AiReadiness.assess(hosted(FAKE_KEY, "gpt-4o-mini")).configured());
    }

    @Test
    void aHostedVendorThatNeedsNoKeyIsConfiguredWithoutOne() {
        Settings s = hosted("", "m");
        s.setHostedVendor("custom");
        s.setApiUrl("http://127.0.0.1:4000/v1");
        assertTrue(AiReadiness.assess(s).configured());
    }

    @Test
    void aLocalProviderWithUrlAndModelIsConfiguredAndNeedsNoKey() {
        assertTrue(AiReadiness.assess(local("http://localhost:11434/v1", "qwen2.5-coder:7b")).configured());
    }

    @Test
    void anEmptyModelIsNotConfigured() {
        AiReadiness.Config l = AiReadiness.assess(local("http://localhost:11434/v1", " "));
        assertFalse(l.configured());
        assertEquals(EnumSet.of(AiReadiness.Piece.MODEL), l.missing);
        AiReadiness.Config h = AiReadiness.assess(hosted(FAKE_KEY, ""));
        assertEquals(EnumSet.of(AiReadiness.Piece.MODEL), h.missing);
    }

    @Test
    void aMissingOrUnusableUrlIsNamed() {
        assertEquals(EnumSet.of(AiReadiness.Piece.URL), AiReadiness.assess(local("", "m")).missing);
        assertEquals(EnumSet.of(AiReadiness.Piece.URL), AiReadiness.assess(local("not a url", "m")).missing);
        assertEquals(EnumSet.of(AiReadiness.Piece.URL), AiReadiness.assess(local("file:///etc/passwd", "m")).missing);
        Settings h = hosted(FAKE_KEY, "m");
        h.setApiUrl("https://YOUR-RESOURCE.openai.azure.com/openai/v1");
        assertEquals(EnumSet.of(AiReadiness.Piece.URL), AiReadiness.assess(h).missing);
    }

    @Test
    void aGatewayNeedsItsUrlsAndCredentialsButNotAModel() {
        Settings g = new Settings();
        g.setApiProvider("gateway");
        g.setGatewayApiUrl("https://your-llm-gateway.example.com/v1");   // the shipped placeholder
        g.setGatewayTokenUrl("");
        AiReadiness.Config c = AiReadiness.assess(g);
        assertEquals(EnumSet.of(AiReadiness.Piece.URL, AiReadiness.Piece.KEY), c.missing);

        g.setGatewayApiUrl("https://gw.internal.test/chat");
        g.setGatewayTokenUrl("https://sso.internal.test/token");
        g.setGatewayUsername("u");
        g.setGatewayPassword("pw-not-real");
        g.setGatewayClientId("c");
        g.setModel("gw-model");   // set so the secrets fallback is never consulted in a test
        // A public client has no secret: still a setup a call can be attempted with.
        assertTrue(AiReadiness.assess(g).configured());
        g.setGatewayClientSecret("cs-not-real");
        assertTrue(AiReadiness.assess(g).configured());

        g.setGatewayPassword("");
        assertEquals(EnumSet.of(AiReadiness.Piece.KEY), AiReadiness.assess(g).missing);
    }

    @Test
    void theFingerprintChangesWithAnythingThatDecidesTheCall() {
        Settings a = hosted(FAKE_KEY, "m1");
        String base = AiReadiness.fingerprint(a);
        assertEquals(base, AiReadiness.fingerprint(hosted(FAKE_KEY, "m1")));
        assertNotEquals(base, AiReadiness.fingerprint(hosted(FAKE_KEY, "m2")));
        assertNotEquals(base, AiReadiness.fingerprint(hosted(FAKE_KEY + "x", "m1")));
        assertFalse(base.contains(FAKE_KEY));
    }

    // ------------------------------------------------------------------ the check and its cache

    private static final class Counting implements AiReadiness.Prober {
        final AtomicInteger calls = new AtomicInteger();
        final List<Thread> threads = new CopyOnWriteArrayList<>();
        volatile AiReadiness.Raw answer = new AiReadiness.Raw(true, 200, "ok", "", 42);

        @Override public AiReadiness.Raw probe() {
            calls.incrementAndGet();
            threads.add(Thread.currentThread());
            return answer;
        }
    }

    @Test
    void aFreshResultIsReusedUntilItExpiresOrTheSettingsChange() {
        Counting prober = new Counting();
        AtomicLong now = new AtomicLong(1_000_000L);
        AiReadiness r = new AiReadiness(prober, null, null, now::get, AiReadiness.DEFAULT_TTL_MS);

        assertNull(r.fresh("A"), "nothing is known before a check");
        assertEquals(0, prober.calls.get(), "asking for the cache never probes");

        AiReadiness.Probe first = r.check("A", false);
        assertTrue(first.reachable());
        assertEquals(42, first.latencyMs);
        assertEquals(1, prober.calls.get());

        now.addAndGet(60_000L);
        assertSame(first, r.check("A", false), "within the window the result is reused");
        assertEquals(1, prober.calls.get());

        assertNull(r.fresh("B"), "another settings fingerprint has no result");
        r.check("B", false);
        assertEquals(2, prober.calls.get(), "changed settings probe again");

        now.addAndGet(AiReadiness.DEFAULT_TTL_MS);
        assertNull(r.fresh("B"), "an old result is not fresh");
        r.check("B", false);
        assertEquals(3, prober.calls.get());

        r.check("B", true);
        assertEquals(4, prober.calls.get(), "the user's own test always probes");

        r.invalidate();
        assertNull(r.fresh("B"));
    }

    @Test
    void theCheckRefusesToRunOnTheEventDispatchThread() throws Exception {
        Counting prober = new Counting();
        AiReadiness r = new AiReadiness(prober, null, null, System::currentTimeMillis, 1000);
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                r.check("A", true);
            } catch (Throwable t) {
                thrown.set(t);
            }
        });
        assertTrue(thrown.get() instanceof IllegalStateException, "a probe on the EDT must be refused");
        assertEquals(0, prober.calls.get());
    }

    @Test
    void aFailingProberIsAnUnreachableResultNotAnException() {
        AiReadiness r = new AiReadiness(() -> { throw new java.net.SocketTimeoutException("Read timed out"); },
                null, null, System::currentTimeMillis, 1000);
        AiReadiness.Probe p = r.check("A", false);
        assertFalse(p.reachable());
        assertEquals(AiReadiness.Category.TIMEOUT, p.category);
    }

    @Test
    void repliesAreReducedToAGenericCategory() {
        assertEquals(AiReadiness.Category.REACHABLE, AiReadiness.categorize(new AiReadiness.Raw(true, 200, "", "", 1)));
        assertEquals(AiReadiness.Category.UNAUTHORIZED, AiReadiness.categorize(new AiReadiness.Raw(false, 401, "", "", 1)));
        assertEquals(AiReadiness.Category.UNAUTHORIZED, AiReadiness.categorize(new AiReadiness.Raw(false, 403, "", "", 1)));
        assertEquals(AiReadiness.Category.MODEL_NOT_FOUND, AiReadiness.categorize(new AiReadiness.Raw(false, 404, "", "", 1)));
        assertEquals(AiReadiness.Category.RATE_LIMITED, AiReadiness.categorize(new AiReadiness.Raw(false, 429, "", "", 1)));
        assertEquals(AiReadiness.Category.TIMEOUT, AiReadiness.categorize(new AiReadiness.Raw(false, 0, "Connection timeout", "", 1)));
        assertEquals(AiReadiness.Category.NO_CONNECTION, AiReadiness.categorize(new AiReadiness.Raw(false, 0, "Connection refused", "", 1)));
        assertEquals(AiReadiness.Category.NO_CONNECTION, AiReadiness.categorize(new AiReadiness.Raw(false, 0, "Unknown host", "", 1)));
        assertEquals(AiReadiness.Category.UNAUTHORIZED, AiReadiness.categorize(new AiReadiness.Raw(false, 0,
                "Connection error: Exception", "Error: Keycloak token request failed: 401 - {}", 1)));
        assertEquals(AiReadiness.Category.OTHER, AiReadiness.categorize(new AiReadiness.Raw(false, 500, "Server error: 500", "boom", 1)));
        for (AiReadiness.Category c : AiReadiness.Category.values()) {
            if (c == AiReadiness.Category.REACHABLE) continue;
            for (String lang : new String[]{"tr", "en"}) {
                I18n.setLang(lang);
                try {
                    assertNotEquals(c.i18nKey(), I18n.t(c.i18nKey()), "no text for " + c + " in " + lang);
                } finally {
                    I18n.setLang("tr");
                }
            }
        }
    }

    // ------------------------------------------------------------------ what reaches the log

    @Test
    void theLogLineCarriesNoKeyNoAuthorizationValueNoUserinfoAndNoLineBreak() {
        final List<String> logged = new CopyOnWriteArrayList<>();
        final String reply = "bad request\r\nAuthorization: Bearer " + FAKE_KEY + "\nkey was " + FAKE_KEY
                + " url=https://alice:pw-not-real@llm.test/v1 api_key=other-not-real sk-abcdefghijklmnop";
        AiReadiness r = new AiReadiness(() -> new AiReadiness.Raw(false, 500, "Server error: 500", reply, 7),
                () -> Collections.singletonList(FAKE_KEY), logged::add, System::currentTimeMillis, 1000);
        r.check("A", false);

        assertEquals(1, logged.size(), "one line per check");
        String line = logged.get(0);
        assertFalse(line.contains(FAKE_KEY), line);
        assertFalse(line.contains("pw-not-real"), line);
        assertFalse(line.contains("alice"), line);
        assertFalse(line.contains("other-not-real"), line);
        assertFalse(line.contains("sk-abcdefghijklmnop"), line);
        assertFalse(line.contains("\n") || line.contains("\r"), line);
        assertTrue(line.contains("OTHER"), line);
        assertTrue(line.contains("llm.test"), "the host itself is fine to log: " + line);
    }

    // ------------------------------------------------------------------ the consents and the plan

    private static final class Recorder implements TaskGate.Consents {
        final List<String> asked = new ArrayList<>();
        boolean scope = true, accounts = true, intrusive = true, testEnv = true;

        @Override public boolean scope() { asked.add("scope"); return scope; }

        @Override public boolean accounts() { asked.add("accounts"); return accounts; }

        @Override public boolean intrusive() { asked.add("intrusive"); return intrusive; }

        @Override public boolean testEnvironment() { asked.add("testEnv"); return testEnv; }
    }

    @Test
    void anUnreachableModelStillStartsTheTaskWithTheAgentPlannedOutAndTheSameQuestionsAsked() {
        AiReadiness.Probe down = AiReadiness.Probe.of(AiReadiness.Category.TIMEOUT, 15000);
        Recorder rec = new Recorder();
        TaskOptions o = TaskGate.decide(rec, true, true, true, down);

        assertNotNull(o, "a dead model does not stop the task");
        assertEquals(Arrays.asList("scope", "accounts", "intrusive", "testEnv"), rec.asked, "same questions, same order");
        assertFalse(o.aiConfigured);
        assertTrue(o.aiUnreachable);
        assertTrue(o.testEnvConsent);
        assertEquals("task.skip.aiUnreachable", TaskPlan.skipReason(TaskStep.AGENT, o));

        TaskOptions healthy = TaskGate.decide(new Recorder(), true, true, true,
                AiReadiness.Probe.of(AiReadiness.Category.REACHABLE, 5));
        assertEquals(TaskPlan.stepsFor(healthy), TaskPlan.stepsFor(o), "the steps themselves are unchanged");
        for (TaskStep s : TaskPlan.stepsFor(o)) {
            if (s != TaskStep.AGENT) assertNull(TaskPlan.skipReason(s, o), s + " still runs");
        }
        assertNull(TaskPlan.skipReason(TaskStep.AGENT, healthy));
    }

    @Test
    void readOnlyStaysTheDefaultAndOnlyTheQuestionsThatApplyAreAsked() {
        Recorder rec = new Recorder();
        TaskOptions o = TaskGate.decide(rec, false, false, true, null);
        assertEquals(Arrays.asList("scope", "accounts"), rec.asked);
        assertFalse(o.testEnvConsent);
        assertTrue(o.aiConfigured, "no check result: the configured model is planned as before");
        assertFalse(o.aiUnreachable);
    }

    @Test
    void aDeclinedQuestionStopsEverythingAfterIt() {
        Recorder rec = new Recorder();
        rec.scope = false;
        assertNull(TaskGate.decide(rec, true, true, true, null));
        assertEquals(Collections.singletonList("scope"), rec.asked);

        rec = new Recorder();
        rec.intrusive = false;
        assertNull(TaskGate.decide(rec, true, true, true, null));
        assertEquals(Arrays.asList("scope", "accounts", "intrusive"), rec.asked);

        rec = new Recorder();
        rec.accounts = false;
        assertNull(TaskGate.decide(rec, true, true, true, null));
        assertEquals(Arrays.asList("scope", "accounts"), rec.asked);

        rec = new Recorder();
        rec.testEnv = false;
        assertNull(TaskGate.decide(rec, true, false, true, null));
        assertEquals(Arrays.asList("scope", "accounts", "testEnv"), rec.asked);
    }

    @Test
    void theRunnerSkipsTheAgentWithTheUnreachableReasonAndRunsTheRest() throws Exception {
        I18n.setLang("en");
        try {
            TaskOptions o = new TaskOptions(false, true, false, true);
            final List<TaskStep> ran = new CopyOnWriteArrayList<>();
            final AtomicReference<StepOutcome> agent = new AtomicReference<>();
            final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
            TaskListener l = new TaskListener() {
                @Override public void onTaskStarted(List<TaskStep> plan) { }

                @Override public void onStepStarted(TaskStep step) { }

                @Override public void onStepProgress(TaskStep step, String message) { }

                @Override public void onStepFinished(TaskStep step, StepOutcome outcome) {
                    if (step == TaskStep.AGENT) agent.set(outcome);
                }

                @Override public void onTaskFinished(TaskSummary summary) { done.countDown(); }
            };
            ScanTask t = new ScanTask(new TaskContext(null, o), (step, ctx, lis) -> {
                ran.add(step);
                return StepOutcome.done("ok", null);
            }, l, null);
            t.start();
            assertTrue(done.await(5, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX, TaskStep.ACCESS), ran);
            assertEquals(StepOutcome.Status.SKIPPED, agent.get().status);
            assertEquals("Skipped: AI model unreachable", agent.get().summary);
        } finally {
            I18n.setLang("tr");
        }
    }
}
