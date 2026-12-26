package burp.task;

import burp.i18n.I18n;

import burp.Finding;
import burp.IHttpRequestResponse;
import burp.MultiSessionTester;
import burp.ScanManager;
import burp.authz.AccessModel;
import burp.engine.DetectionStage;
import burp.engine.StageListener;
import burp.engine.StageResult;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Which operation each step calls and — the point of the class — with which permission. The fake records
 * every call together with the write permission it was given.
 */
class ScanStepExecutorTest {

    private static final class FakeOps implements ScanOps {
        final List<String> calls = new ArrayList<>();
        String seedMethod = "GET";
        boolean accessReturnsNull = false;
        /** How many of the agent's runs find no AI to talk to: {over-model, per site-hunt run}. */
        int modelRunsDown = 0, siteRuns = 4, siteRunsDown = 0;
        AccessModel model = new AccessModel();
        List<IHttpRequestResponse> targetsSeenByMatrix;
        List<MultiSessionTester.UserSession> rolesSeenByMatrix;
        AccessModel modelSeenByAgent;

        public String methodOf(IHttpRequestResponse request) { return seedMethod; }

        public List<MultiSessionTester.UserSession> prepareIdentities(IHttpRequestResponse seed, StageListener l) {
            calls.add("prepare");
            return new ArrayList<>(Arrays.asList((MultiSessionTester.UserSession) null, null));
        }

        public List<IHttpRequestResponse> selectTargets(IHttpRequestResponse seed) {
            calls.add("targets");
            return new ArrayList<>(Arrays.asList((IHttpRequestResponse) null, null, null));
        }

        burp.recon.SessionCrawler.Outcome crawlOutcome; // null: the crawl did not run
        List<MultiSessionTester.UserSession> rolesSeenByCrawl;

        @Override
        public burp.recon.SessionCrawler.Outcome crawl(IHttpRequestResponse seed,
                                                       List<MultiSessionTester.UserSession> roles, StageListener l) {
            calls.add("crawl");
            rolesSeenByCrawl = roles;
            return crawlOutcome;
        }

        boolean jsThrows = false;

        public ScanManager.JsOutcome analyzeJavaScript(IHttpRequestResponse seed, StageListener l) {
            calls.add("js");
            if (jsThrows) throw new IllegalStateException("parser bug");
            return new ScanManager.JsOutcome(7, 3, 2, Collections.<Finding>emptyList());
        }

        public List<Finding> probeAiFrameworks(IHttpRequestResponse seed, StageListener l) {
            calls.add("fingerprint");
            return Collections.emptyList();
        }

        public List<Finding> authorizationMatrix(IHttpRequestResponse seed, List<IHttpRequestResponse> targets,
                                                 List<MultiSessionTester.UserSession> roles, boolean allowWrites,
                                                 StageListener l) {
            calls.add("matrix writes=" + allowWrites);
            targetsSeenByMatrix = targets;
            rolesSeenByMatrix = roles;
            return Collections.emptyList();
        }

        public ScanManager.AccessOutcome crossAccountAccess(IHttpRequestResponse seed, boolean allowWrites,
                                                            boolean aiAvailable, StageListener l) {
            calls.add("access writes=" + allowWrites + " ai=" + aiAvailable);
            if (accessReturnsNull) return null;
            return new ScanManager.AccessOutcome(model, new ArrayList<MultiSessionTester.UserSession>(),
                    Arrays.asList(finding(false), finding(true)), 1);
        }

        public List<Finding> heuristicRequestScan(IHttpRequestResponse seed, StageListener l) {
            calls.add("heuristic-request");
            return Collections.emptyList();
        }

        public List<Finding> heuristicSiteScan(IHttpRequestResponse seed, boolean readOnly, StageListener l) {
            calls.add("heuristic-site readOnly=" + readOnly);
            return Collections.emptyList();
        }

        public ScanManager.AgentOutcome agentOverModel(IHttpRequestResponse seed, AccessModel m,
                                                       boolean allowWrites, StageListener l) {
            calls.add("agent-model writes=" + allowWrites);
            modelSeenByAgent = m;
            List<Finding> fs = modelRunsDown > 0 ? new ArrayList<Finding>()
                    : new ArrayList<>(Collections.singletonList(finding(false)));
            return new ScanManager.AgentOutcome(fs, 1, modelRunsDown);
        }

        public ScanManager.AgentOutcome agentSiteHunt(IHttpRequestResponse seed, StageListener l) {
            calls.add("agent-site");
            if (siteRuns < 0) return null; // an engine returning nothing must not break the step
            return new ScanManager.AgentOutcome(null, siteRuns, siteRunsDown);
        }
    }

    /** A listener that can be flipped to "stopped" and keeps the lines a step logged. */
    private static final class Probe implements StageListener {
        boolean aborted = false;
        final List<String> log = new ArrayList<>();
        public void onStageStart(DetectionStage stage) { }
        public void onStageProgress(DetectionStage stage, String message) { }
        public void onStageComplete(DetectionStage stage, StageResult result) { }
        @Override public boolean isAborted() { return aborted; }
        @Override public void siteLog(String line) { log.add(line); }
    }

    private static Finding finding(boolean needsReview) {
        Finding f = new Finding("BOLA", "High", 0.9, "d", "/x", "e", "x", "r");
        f.setNeedsReview(needsReview);
        return f;
    }

    private static List<String> runAll(FakeOps ops, TaskOptions o) throws Exception {
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, o);
        for (TaskStep step : TaskPlan.stepsFor(o)) ex.execute(step, ctx, new Probe());
        return ops.calls;
    }

    // ------------------------------------------------------------------ permission

    @Test
    void aReadOnlyTaskGivesNoStepPermissionToWrite() throws Exception {
        FakeOps ops = new FakeOps();
        List<String> calls = runAll(ops, new TaskOptions(false, true, true));

        for (String c : calls) {
            assertFalse(c.contains("writes=true"), "read-only task, but: " + c);
            assertFalse(c.contains("readOnly=false"), "read-only task, but: " + c);
        }
        assertTrue(calls.contains("matrix writes=false"));
        assertTrue(calls.contains("access writes=false ai=true"));
        assertTrue(calls.contains("heuristic-site readOnly=true"));
        assertTrue(calls.contains("agent-model writes=false"));
    }

    @Test
    void aReadOnlyTaskDoesNotReSendACapturedWriteRequest() throws Exception {
        for (String method : new String[]{"POST", "PUT", "PATCH", "DELETE", ""}) {
            FakeOps ops = new FakeOps();
            ops.seedMethod = method;
            Probe l = new Probe();
            new ScanStepExecutor(ops).execute(TaskStep.HEURISTIC, new TaskContext(null, new TaskOptions(false, true, true)), l);
            assertFalse(ops.calls.contains("heuristic-request"), "'" + method + "' seed must not be re-sent");
            assertEquals(1, l.log.size(), "and the skip is said out loud");
            assertTrue(ops.calls.contains("heuristic-site readOnly=true"));
        }
    }

    @Test
    void aReadSeedIsScannedInAReadOnlyTask() throws Exception {
        FakeOps ops = new FakeOps();
        new ScanStepExecutor(ops).execute(TaskStep.HEURISTIC,
                new TaskContext(null, new TaskOptions(false, true, true)), new Probe());
        assertEquals(Arrays.asList("heuristic-request", "heuristic-site readOnly=true"), ops.calls);
    }

    @Test
    void writePermissionComesOnlyFromTheTestEnvironmentConsent() throws Exception {
        FakeOps ops = new FakeOps();
        ops.seedMethod = "POST";
        List<String> calls = runAll(ops, new TaskOptions(true, true, true));
        assertTrue(calls.contains("matrix writes=true"));
        assertTrue(calls.contains("access writes=true ai=true"));
        assertTrue(calls.contains("heuristic-request"));
        assertTrue(calls.contains("heuristic-site readOnly=false"));
        assertTrue(calls.contains("agent-model writes=true"));
    }

    // ------------------------------------------------------------------ what each step calls

    @Test
    void stepsShareWhatEarlierStepsProduced() throws Exception {
        FakeOps ops = new FakeOps();
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        for (TaskStep step : TaskPlan.stepsFor(ctx.options)) ex.execute(step, ctx, new Probe());

        assertEquals(Arrays.asList("prepare", "crawl", "js", "targets", "fingerprint", "matrix writes=false",
                "access writes=false ai=true", "agent-model writes=false", "agent-site"), ops.calls);
        assertEquals(3, ops.targetsSeenByMatrix.size(), "the matrix reuses the surface step's targets");
        assertEquals(2, ops.rolesSeenByMatrix.size(), "and the preparation step's identities");
        assertSame(ops.model, ops.modelSeenByAgent, "the agent reuses the access step's ownership model");
    }

    @Test
    void theCrawlWalksWithThePreparedIdentitiesAndReportsWhatItReached() throws Exception {
        FakeOps ops = new FakeOps();
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        ex.execute(TaskStep.PREPARE, ctx, new Probe());
        burp.recon.SessionCrawler.Outcome o = new burp.recon.SessionCrawler.Outcome();
        o.identities = 2;
        o.requests = 17;
        o.scripts = 4;
        o.skippedRisky = 3;
        o.found.add("http://bank.test/a");
        o.found.add("http://bank.test/b");
        ops.crawlOutcome = o;

        StepOutcome done = ex.execute(TaskStep.CRAWL, ctx, new Probe());
        assertEquals(StepOutcome.Status.DONE, done.status);
        assertSame(ctx.roles, ops.rolesSeenByCrawl, "the crawl uses the identities the preparation step made");
        assertEquals(I18n.t("task.sum.crawl", 2, 17, 2, 4) + " · " + I18n.t("task.sum.crawl.risky", 3), done.summary);

        ops.crawlOutcome = null;
        assertEquals(I18n.t("task.sum.crawl.none"), ex.execute(TaskStep.CRAWL, ctx, new Probe()).summary,
                "a crawl that sent nothing says so instead of reporting zero pages as a result");
    }

    @Test
    void jsRunsBeforeTheTargetListAndItsFailureDoesNotCostTheTargets() throws Exception {
        FakeOps ops = new FakeOps();
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        StepOutcome ok = ex.execute(TaskStep.SURFACE, ctx, new Probe());
        assertEquals(Arrays.asList("js", "targets", "fingerprint"), ops.calls,
                "endpoints the JS step verifies must already be in the site map when targets are picked");
        assertTrue(ok.summary.contains("7"), ok.summary);

        FakeOps broken = new FakeOps();
        broken.jsThrows = true;
        TaskContext ctx2 = new TaskContext(null, new TaskOptions(false, true, false));
        StepOutcome still = new ScanStepExecutor(broken).execute(TaskStep.SURFACE, ctx2, new Probe());
        assertEquals(StepOutcome.Status.DONE, still.status);
        assertEquals(3, ctx2.targets.size());
    }

    @Test
    void aStepCopesWhenTheStepsBeforeItDidNotRun() throws Exception {
        FakeOps ops = new FakeOps();
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));

        StepOutcome m = ex.execute(TaskStep.MATRIX, ctx, new Probe());
        assertEquals(StepOutcome.Status.DONE, m.status);
        assertEquals(Arrays.asList("targets", "matrix writes=false"), ops.calls, "targets are worked out on demand");
        assertTrue(ops.rolesSeenByMatrix.isEmpty(), "no identities = anonymous-only matrix, not a crash");

        ops.calls.clear();
        Probe l = new Probe();
        StepOutcome a = ex.execute(TaskStep.AGENT, ctx, l);
        assertEquals(StepOutcome.Status.DONE, a.status);
        assertEquals(Collections.singletonList("agent-site"), ops.calls, "no ownership model = no model pass");
        assertEquals(1, l.log.size());
    }

    @Test
    void withTheHeuristicLayerOnTheEndpointHuntIsNotAddedOnTop() throws Exception {
        FakeOps ops = new FakeOps();
        List<String> calls = runAll(ops, new TaskOptions(false, true, true));
        assertFalse(calls.contains("agent-site"));
        assertTrue(calls.contains("agent-model writes=false"));
    }

    @Test
    void theAccessStepIsToldWhetherAModelIsAvailable() throws Exception {
        FakeOps ops = new FakeOps();
        new ScanStepExecutor(ops).execute(TaskStep.ACCESS,
                new TaskContext(null, new TaskOptions(false, false, false)), new Probe());
        assertEquals(Collections.singletonList("access writes=false ai=false"), ops.calls,
                "no model: the AI-dependent parts of the pass are left out, the rest runs");
    }

    // ------------------------------------------------------------------ the agent and a missing AI

    private static StepOutcome agentStep(FakeOps ops) throws Exception {
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        ctx.accessModel = ops.model;
        return new ScanStepExecutor(ops).execute(TaskStep.AGENT, ctx, new Probe());
    }

    @Test
    void anAgentThatNeverReachedItsModelIsAFailureNotNoFindings() throws Exception {
        FakeOps ops = new FakeOps();
        ops.modelRunsDown = 1;
        ops.siteRunsDown = ops.siteRuns;
        StepOutcome o = agentStep(ops);
        assertEquals(StepOutcome.Status.FAILED, o.status);
        assertNotEquals(ScanStepExecutor.findingsLine(Collections.<Finding>emptyList()), o.summary,
                "must not read as a clean result");
    }

    @Test
    void aPartlyUnreachableModelIsSaidInTheSummary() throws Exception {
        FakeOps ops = new FakeOps();
        ops.siteRunsDown = 3;
        StepOutcome o = agentStep(ops);
        assertEquals(StepOutcome.Status.DONE, o.status);
        assertEquals(1, o.findings.size());
        assertTrue(o.summary.contains("3") && o.summary.contains("5"), "3 of 5 runs had no answer: " + o.summary);
    }

    @Test
    void aHealthyAgentRunReportsItsFindingsPlainly() throws Exception {
        FakeOps ops = new FakeOps();
        StepOutcome o = agentStep(ops);
        assertEquals(StepOutcome.Status.DONE, o.status);
        assertEquals(ScanStepExecutor.findingsLine(o.findings), o.summary);
    }

    @Test
    void anAgentWithNothingToRunIsNotReportedAsAnOutage() throws Exception {
        FakeOps ops = new FakeOps();
        ops.siteRuns = 0;
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false)); // no ownership model
        StepOutcome o = new ScanStepExecutor(ops).execute(TaskStep.AGENT, ctx, new Probe());
        assertEquals(StepOutcome.Status.DONE, o.status);

        ops.siteRuns = -1; // the engine returned nothing at all
        assertEquals(StepOutcome.Status.DONE, new ScanStepExecutor(ops).execute(TaskStep.AGENT, ctx, new Probe()).status);
    }

    @Test
    void aStoppedStepDoesNotStartItsSecondHalf() throws Exception {
        FakeOps ops = new FakeOps();
        Probe l = new Probe();
        l.aborted = true;
        ScanStepExecutor ex = new ScanStepExecutor(ops);
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, true));
        ex.execute(TaskStep.HEURISTIC, ctx, l);
        assertFalse(ops.calls.contains("heuristic-site readOnly=true"));

        ops.calls.clear();
        ex.execute(TaskStep.AGENT, new TaskContext(null, new TaskOptions(false, true, false)), l);
        assertFalse(ops.calls.contains("agent-site"));
    }

    // ------------------------------------------------------------------ outcomes

    @Test
    void accessOutcomeCarriesTheSurfacedFindingsAndFillsTheContext() throws Exception {
        FakeOps ops = new FakeOps();
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        StepOutcome o = new ScanStepExecutor(ops).execute(TaskStep.ACCESS, ctx, new Probe());
        assertEquals(2, o.findings.size());
        assertSame(ops.model, ctx.accessModel);
        assertEquals(ScanStepExecutor.findingsLine(o.findings), o.summary);
    }

    @Test
    void anAccessPassThatReturnsNothingIsAFailureNotAnEmptySuccess() throws Exception {
        FakeOps ops = new FakeOps();
        ops.accessReturnsNull = true;
        TaskContext ctx = new TaskContext(null, new TaskOptions(false, true, false));
        StepOutcome o = new ScanStepExecutor(ops).execute(TaskStep.ACCESS, ctx, new Probe());
        assertEquals(StepOutcome.Status.FAILED, o.status);
        assertNull(ctx.accessModel);
    }

    @Test
    void findingsLineCountsConfirmedAndReviewSeparately() {
        Finding fp = finding(false);
        fp.setFalsePositive(true);
        String none = ScanStepExecutor.findingsLine(Collections.<Finding>emptyList());
        String onlyFp = ScanStepExecutor.findingsLine(Collections.singletonList(fp));
        assertEquals(none, onlyFp, "a false positive is not a finding");
        String mixed = ScanStepExecutor.findingsLine(Arrays.asList(finding(false), finding(false), finding(true)));
        assertTrue(mixed.contains("2") && mixed.contains("1"), mixed);
        assertNotEquals(none, mixed);
    }

    @Test
    void executorNeedsItsOperations() {
        assertThrows(IllegalArgumentException.class, () -> new ScanStepExecutor(null));
    }
}
