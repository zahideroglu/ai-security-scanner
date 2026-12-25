package burp.task;

import burp.Finding;
import burp.engine.DetectionStage;
import burp.engine.StageResult;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** The runner's own rules — order, skip, failure isolation, stop — with a scripted executor (no Burp). */
class ScanTaskTest {

    /** Records every observer call as one line. */
    private static class Recorder implements TaskListener {
        final List<String> events = Collections.synchronizedList(new ArrayList<String>());
        volatile TaskSummary summary;

        public void onTaskStarted(List<TaskStep> plan) { events.add("task-start " + plan.size()); }
        public void onStepStarted(TaskStep step) { events.add("start " + step); }
        public void onStepProgress(TaskStep step, String message) { events.add("progress " + step + " " + message); }
        public void onStepStatus(TaskStep step, String status) { events.add("status " + step + " " + status); }
        public void onStepFinished(TaskStep step, StepOutcome o) { events.add("end " + step + " " + o.status); }
        public void onTaskFinished(TaskSummary s) { summary = s; events.add("task-end"); }
    }

    private static final TaskOptions AI = new TaskOptions(false, true, false);
    private static final TaskOptions NO_AI = new TaskOptions(false, false, false);

    private static Finding finding(String type, boolean needsReview) {
        Finding f = new Finding(type, "High", 0.9, "d", "/x", "e", "x", "r");
        f.setNeedsReview(needsReview);
        return f;
    }

    private static ScanTask task(TaskOptions o, StepExecutor ex, Recorder rec) {
        return new ScanTask(new TaskContext(null, o), ex, rec, null);
    }

    // ------------------------------------------------------------------ order

    @Test
    void stepsRunOneAfterAnotherInPlanOrder() {
        final List<TaskStep> ran = new ArrayList<>();
        Recorder rec = new Recorder();
        TaskSummary s = task(AI, (step, ctx, l) -> { ran.add(step); return StepOutcome.done("ok", null); }, rec)
                .runBlocking();

        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX,
                TaskStep.ACCESS, TaskStep.AGENT), ran);
        assertEquals(Arrays.asList(
                "task-start 6",
                "start PREPARE", "end PREPARE DONE",
                "start CRAWL", "end CRAWL DONE",
                "start SURFACE", "end SURFACE DONE",
                "start MATRIX", "end MATRIX DONE",
                "start ACCESS", "end ACCESS DONE",
                "start AGENT", "end AGENT DONE",
                "task-end"), rec.events);
        assertFalse(s.stopped);
        assertEquals(6, s.count(StepOutcome.Status.DONE));
    }

    // ------------------------------------------------------------------ skip

    @Test
    void withoutAiTheAgentStepIsSkippedAndItsExecutorIsNeverCalled() {
        final List<TaskStep> ran = new ArrayList<>();
        Recorder rec = new Recorder();
        TaskSummary s = task(NO_AI, (step, ctx, l) -> { ran.add(step); return StepOutcome.done("ok", null); }, rec)
                .runBlocking();

        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX, TaskStep.ACCESS), ran);
        assertEquals(StepOutcome.Status.DONE, s.outcomes.get(TaskStep.ACCESS).status,
                "cross-owner BOLA needs no model");
        assertEquals(StepOutcome.Status.SKIPPED, s.outcomes.get(TaskStep.AGENT).status);
        assertFalse(s.outcomes.get(TaskStep.AGENT).summary.isEmpty(), "a skipped step says why");
        assertFalse(rec.events.contains("start AGENT"), "a skipped step never starts");
        assertTrue(rec.events.contains("end AGENT SKIPPED"), "but the observer is told it was skipped");
    }

    // ------------------------------------------------------------------ failure is local

    @Test
    void aStepThatThrowsIsRecordedAsFailedAndTheNextStepStillRuns() {
        final List<TaskStep> ran = new ArrayList<>();
        StringWriter errText = new StringWriter();
        Recorder rec = new Recorder();
        ScanTask t = new ScanTask(new TaskContext(null, AI), (step, ctx, l) -> {
            ran.add(step);
            if (step == TaskStep.SURFACE) throw new IllegalStateException("db password=hunter2 unreachable");
            return StepOutcome.done("ok", null);
        }, rec, new PrintWriter(errText, true));
        TaskSummary s = t.runBlocking();

        assertEquals(6, ran.size(), "every step was attempted");
        StepOutcome failed = s.outcomes.get(TaskStep.SURFACE);
        assertEquals(StepOutcome.Status.FAILED, failed.status);
        assertFalse(failed.summary.contains("hunter2"), "the step row gets a plain line, not the exception text");
        assertTrue(errText.toString().contains("IllegalStateException"), "the detail goes to the error stream");
        assertEquals(StepOutcome.Status.DONE, s.outcomes.get(TaskStep.MATRIX).status);
        assertEquals(StepOutcome.Status.DONE, s.outcomes.get(TaskStep.AGENT).status);
        assertFalse(s.stopped);
    }

    @Test
    void anExecutorThatReturnsNothingCountsAsAFailure() {
        TaskSummary s = task(AI, (step, ctx, l) -> step == TaskStep.MATRIX ? null : StepOutcome.done("ok", null),
                new Recorder()).runBlocking();
        assertEquals(StepOutcome.Status.FAILED, s.outcomes.get(TaskStep.MATRIX).status);
        assertEquals(StepOutcome.Status.DONE, s.outcomes.get(TaskStep.ACCESS).status);
    }

    @Test
    void anObserverThatThrowsDoesNotStopTheTask() {
        final List<TaskStep> ran = new ArrayList<>();
        TaskListener broken = new TaskListener() {
            public void onTaskStarted(List<TaskStep> plan) { throw new RuntimeException("ui"); }
            public void onStepStarted(TaskStep step) { throw new RuntimeException("ui"); }
            public void onStepProgress(TaskStep step, String message) { throw new RuntimeException("ui"); }
            public void onStepFinished(TaskStep step, StepOutcome outcome) { throw new RuntimeException("ui"); }
            public void onTaskFinished(TaskSummary summary) { throw new RuntimeException("ui"); }
        };
        TaskSummary s = new ScanTask(new TaskContext(null, AI), (step, ctx, l) -> {
            ran.add(step);
            l.onStageProgress(DetectionStage.EXECUTE, "working");
            return StepOutcome.done("ok", null);
        }, broken, null).runBlocking();
        assertEquals(6, ran.size());
        assertEquals(6, s.count(StepOutcome.Status.DONE));
    }

    // ------------------------------------------------------------------ stop

    @Test
    void stopDuringAStepTellsThatStepAndStartsNoOther() {
        final List<TaskStep> ran = new ArrayList<>();
        final ScanTask[] holder = new ScanTask[1];
        final boolean[] sawAbort = {false};
        Recorder rec = new Recorder();
        holder[0] = task(AI, (step, ctx, l) -> {
            ran.add(step);
            if (step == TaskStep.SURFACE) {
                assertFalse(l.isAborted());
                holder[0].stop();
                sawAbort[0] = l.isAborted(); // what an engine polling between requests would see
            }
            return StepOutcome.done("partial", Collections.singletonList(finding("IDOR", false)));
        }, rec);
        TaskSummary s = holder[0].runBlocking();

        assertTrue(sawAbort[0], "the running step's listener reports the stop");
        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE), ran, "no step starts after Stop");
        assertTrue(s.stopped);
        assertEquals(StepOutcome.Status.DONE, s.outcomes.get(TaskStep.PREPARE).status);
        assertEquals(StepOutcome.Status.STOPPED, s.outcomes.get(TaskStep.SURFACE).status,
                "a step that returned after Stop did not finish its work");
        assertEquals(StepOutcome.Status.NOT_RUN, s.outcomes.get(TaskStep.MATRIX).status);
        assertEquals(StepOutcome.Status.NOT_RUN, s.outcomes.get(TaskStep.AGENT).status);
        assertEquals(3, s.findings.size(), "what was found before the stop is kept");
        assertFalse(rec.events.contains("start MATRIX"));
    }

    @Test
    void stopBeforeStartRunsNothing() {
        final List<TaskStep> ran = new ArrayList<>();
        ScanTask t = task(AI, (step, ctx, l) -> { ran.add(step); return StepOutcome.done("ok", null); }, new Recorder());
        t.stop();
        TaskSummary s = t.runBlocking();
        assertTrue(ran.isEmpty());
        assertEquals(6, s.count(StepOutcome.Status.NOT_RUN));
        assertTrue(s.stopped);
    }

    @Test
    void cancellationFromTheRateLimiterIsAStopNotAFailure() {
        final ScanTask[] holder = new ScanTask[1];
        holder[0] = task(AI, (step, ctx, l) -> {
            if (step == TaskStep.MATRIX) {
                holder[0].stop();
                throw new CancellationException("cancelled while waiting for a slot");
            }
            return StepOutcome.done("ok", null);
        }, new Recorder());
        TaskSummary s = holder[0].runBlocking();
        assertEquals(StepOutcome.Status.STOPPED, s.outcomes.get(TaskStep.MATRIX).status);
        assertEquals(0, s.count(StepOutcome.Status.FAILED));
    }

    @Test
    void startRunsInTheBackgroundAndATaskRunsOnlyOnce() throws Exception {
        final CountDownLatch finished = new CountDownLatch(1);
        final List<TaskStep> ran = Collections.synchronizedList(new ArrayList<TaskStep>());
        Recorder rec = new Recorder() {
            @Override public void onTaskFinished(TaskSummary s) { super.onTaskFinished(s); finished.countDown(); }
        };
        ScanTask t = task(AI, (step, ctx, l) -> { ran.add(step); return StepOutcome.done("ok", null); }, rec);
        t.start();
        t.start(); // second call is ignored
        assertTrue(finished.await(5, TimeUnit.SECONDS));
        assertEquals(6, ran.size(), "the plan ran exactly once");
        assertFalse(t.isRunning());
        assertThrows(IllegalStateException.class, t::runBlocking);
    }

    // ------------------------------------------------------------------ progress and summary

    @Test
    void engineChatterBecomesStepProgressAndBlankLinesAreDropped() {
        Recorder rec = new Recorder();
        task(AI, (step, ctx, l) -> {
            if (step == TaskStep.MATRIX) {
                l.onStageStart(DetectionStage.EXECUTE);
                l.onStageProgress(DetectionStage.EXECUTE, "  12 endpoints  ");
                l.onStageProgress(DetectionStage.EXECUTE, "   ");
                l.onStageComplete(DetectionStage.EXECUTE, StageResult.ok(DetectionStage.EXECUTE, "2 violations"));
                l.siteLog("row");
                l.siteStatus("3 / 12");
                l.siteDone(2, false);           // a run view's concern; nothing for the task
                l.prepareSiteScan("x", 12);
            }
            return StepOutcome.done("ok", null);
        }, rec).runBlocking();

        List<String> matrix = new ArrayList<>();
        for (String e : rec.events) if (e.contains(" MATRIX ") && !e.startsWith("end")) matrix.add(e);
        assertEquals(Arrays.asList(
                "progress MATRIX 12 endpoints",
                "progress MATRIX 2 violations",
                "progress MATRIX row",
                "status MATRIX 3 / 12"), matrix);
    }

    @Test
    void summarySeparatesConfirmedFromNeedsReviewAndIgnoresFalsePositives() {
        final Finding fp = finding("Noise", false);
        fp.setFalsePositive(true);
        TaskSummary s = task(AI, (step, ctx, l) -> {
            if (step == TaskStep.MATRIX) return StepOutcome.done("m", Arrays.asList(finding("BFLA", false), fp));
            if (step == TaskStep.ACCESS) return StepOutcome.done("a",
                    Arrays.asList(finding("BOLA", false), finding("Shared data", true)));
            return StepOutcome.done("ok", null);
        }, new Recorder()).runBlocking();
        assertEquals(2, s.confirmedCount());
        assertEquals(1, s.needsReviewCount());
        assertEquals(4, s.findings.size());
        assertThrows(UnsupportedOperationException.class, () -> s.findings.clear());
        assertThrows(UnsupportedOperationException.class, () -> s.outcomes.clear());
    }

    @Test
    void theListenerHandedToAStepNeverReportsAbortWhileTheTaskRuns() {
        final boolean[] aborted = {true};
        task(AI, (step, ctx, l) -> { aborted[0] = l.isAborted(); return StepOutcome.done("ok", null); },
                new Recorder()).runBlocking();
        assertFalse(aborted[0]);
    }

    @Test
    void requiredCollaboratorsAreChecked() {
        StepExecutor ex = (step, ctx, l) -> StepOutcome.done("ok", null);
        assertThrows(IllegalArgumentException.class, () -> new ScanTask(null, ex, new Recorder(), null));
        assertThrows(IllegalArgumentException.class,
                () -> new ScanTask(new TaskContext(null, AI), null, new Recorder(), null));
        assertThrows(IllegalArgumentException.class,
                () -> new ScanTask(new TaskContext(null, AI), ex, null, null));
    }
}
