package burp.task;

import burp.Finding;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What the task screen shows, without the screen: the board is fed the same calls a running task makes and
 * is asked what it would display.
 */
class TaskBoardTest {

    private static final List<TaskStep> PLAN = Arrays.asList(TaskStep.PREPARE, TaskStep.SURFACE,
            TaskStep.MATRIX, TaskStep.ACCESS, TaskStep.AGENT);

    private static Finding finding(String type, boolean needsReview) {
        Finding f = new Finding(type, "High", 0.9, "d", "/x", "e", "x", "r");
        f.setNeedsReview(needsReview);
        return f;
    }

    private static TaskBoard started() {
        TaskBoard b = new TaskBoard();
        b.begin("shop.test", false);
        b.onTaskStarted(PLAN);
        return b;
    }

    private static TaskBoard.RowState stateOf(TaskBoard b, TaskStep step) {
        for (TaskBoard.Row r : b.rows()) if (r.step == step) return r.state;
        throw new AssertionError("no row for " + step);
    }

    private static TaskBoard.Row rowOf(TaskBoard b, TaskStep step) {
        for (TaskBoard.Row r : b.rows()) if (r.step == step) return r;
        throw new AssertionError("no row for " + step);
    }

    // ------------------------------------------------------------------ before and at the start

    @Test
    void aFreshBoardIsIdleAndEmpty() {
        TaskBoard b = new TaskBoard();
        assertEquals(TaskBoard.Phase.IDLE, b.phase());
        assertTrue(b.rows().isEmpty());
        assertEquals("", b.nowLine());
        assertTrue(b.confirmed().isEmpty());
        assertTrue(b.review().isEmpty());
        assertNull(b.currentStep());
    }

    @Test
    void beginShowsTheTargetAndModeBeforeTheWorkerHasSaidAnything() {
        TaskBoard b = new TaskBoard();
        b.begin("shop.test", true);
        assertEquals(TaskBoard.Phase.RUNNING, b.phase());
        assertEquals("shop.test", b.target());
        assertTrue(b.testEnv());
        assertTrue(b.rows().isEmpty());
    }

    @Test
    void everyPlannedStepIsListedInOrderAndWaiting() {
        TaskBoard b = started();
        List<TaskStep> shown = new ArrayList<>();
        for (TaskBoard.Row r : b.rows()) {
            shown.add(r.step);
            assertEquals(TaskBoard.RowState.PENDING, r.state);
        }
        assertEquals(PLAN, shown);
        assertEquals(5, b.planSize());
        assertEquals(0, b.stepPosition());
    }

    // ------------------------------------------------------------------ while a step runs

    @Test
    void theRunningStepIsMarkedAndItsLatestLineIsTheNowLine() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.PREPARE);
        b.onStepProgress(TaskStep.PREPARE, "alice oturumu açıldı");
        b.onStepProgress(TaskStep.PREPARE, "bob oturumu açıldı");

        assertEquals(TaskStep.PREPARE, b.currentStep());
        assertEquals(TaskBoard.RowState.RUNNING, stateOf(b, TaskStep.PREPARE));
        assertEquals("bob oturumu açıldı", b.nowLine());
        assertEquals(1, b.stepPosition());
        assertEquals(Arrays.asList("alice oturumu açıldı", "bob oturumu açıldı"), b.recentLines(10));
    }

    @Test
    void theShortPositionTextBelongsToItsStepRow() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.MATRIX);
        b.onStepStatus(TaskStep.MATRIX, "12 / 48");
        assertEquals("12 / 48", rowOf(b, TaskStep.MATRIX).status);
        assertEquals("", rowOf(b, TaskStep.ACCESS).status);
    }

    @Test
    void blankLinesNeverReplaceWhatIsBeingShown() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.SURFACE);
        b.onStepProgress(TaskStep.SURFACE, "48 uç nokta");
        b.onStepProgress(TaskStep.SURFACE, "   ");
        b.onStepProgress(TaskStep.SURFACE, null);
        assertEquals("48 uç nokta", b.nowLine());
        assertEquals(1, b.recentLines(10).size());
    }

    @Test
    void onlyTheNewestLinesAreAskedForAndTheLogDoesNotGrowWithoutBound() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.AGENT);
        for (int i = 1; i <= TaskBoard.MAX_LOG_LINES + 50; i++) b.onStepProgress(TaskStep.AGENT, "satır " + i);

        assertEquals(TaskBoard.MAX_LOG_LINES, b.logSize());
        List<String> last3 = b.recentLines(3);
        int n = TaskBoard.MAX_LOG_LINES + 50;
        assertEquals(Arrays.asList("satır " + (n - 2), "satır " + (n - 1), "satır " + n), last3);
        // The oldest lines are the ones that went.
        assertEquals("satır 51", b.recentLines(TaskBoard.MAX_LOG_LINES).get(0));
    }

    @Test
    void aTickingCounterStaysOneLineThatShowsTheLatestCount() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.MATRIX);
        for (int i = 1; i <= 19; i++) b.onStepProgress(TaskStep.MATRIX, "Matris: " + i + "/19 endpoint × 4 rol");

        assertEquals(1, b.logSize());
        assertEquals("Matris: 19/19 endpoint × 4 rol", b.recentLines(5).get(0));
        assertEquals("Matris: 19/19 endpoint × 4 rol", b.nowLine());
        assertEquals(19, b.linesSeen(), "every line still counts as seen, so the view refreshes");
    }

    @Test
    void theSameLineSaidTwiceIsShownOnce() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.AGENT);
        b.onStepProgress(TaskStep.AGENT, "ajan düşünüyor…");
        b.onStepProgress(TaskStep.AGENT, "ajan düşünüyor…");
        assertEquals(1, b.logSize());
    }

    @Test
    void linesThatDifferInAnIdOrAPathAreNotMistakenForACounter() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.ACCESS);
        b.onStepProgress(TaskStep.ACCESS, "GET /api/cards/7001: bob 404 aldı");
        b.onStepProgress(TaskStep.ACCESS, "GET /api/cards/7002: bob 404 aldı");
        b.onStepProgress(TaskStep.ACCESS, "GET /api/a/1/2 denendi");
        b.onStepProgress(TaskStep.ACCESS, "GET /api/a/1/3 denendi");
        b.onStepProgress(TaskStep.ACCESS, "sürüm 1.2/3.4 görüldü");
        b.onStepProgress(TaskStep.ACCESS, "sürüm 1.2/3.5 görüldü");

        assertEquals(6, b.logSize(), "each of these says something different and must stay");
    }

    @Test
    void aCounterInterruptedByAnotherLineStartsANewLine() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.MATRIX);
        b.onStepProgress(TaskStep.MATRIX, "Matris: 1/19 endpoint × 4 rol");
        b.onStepProgress(TaskStep.MATRIX, "Oturum yenilendi.");
        b.onStepProgress(TaskStep.MATRIX, "Matris: 2/19 endpoint × 4 rol");

        assertEquals(Arrays.asList("Matris: 1/19 endpoint × 4 rol", "Oturum yenilendi.",
                "Matris: 2/19 endpoint × 4 rol"), b.recentLines(10));
    }

    @Test
    void aStepSummaryIsNeverSwallowedByACounterAndTheNextStepStartsFresh() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.SURFACE);
        b.onStepProgress(TaskStep.SURFACE, "tarandı 3/9");
        b.onStepFinished(TaskStep.SURFACE, StepOutcome.done("tarandı 9/9", null));
        b.onStepStarted(TaskStep.MATRIX);
        b.onStepProgress(TaskStep.MATRIX, "tarandı 1/9");

        assertEquals(3, b.logSize());
    }

    // ------------------------------------------------------------------ how a step ends

    @Test
    void aFinishedStepShowsItsSummaryAndTheNextOneTakesOver() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.PREPARE);
        b.onStepFinished(TaskStep.PREPARE, StepOutcome.done("3 kimlik hazır", null).withDuration(4200));
        b.onStepStarted(TaskStep.SURFACE);

        TaskBoard.Row prepare = rowOf(b, TaskStep.PREPARE);
        assertEquals(TaskBoard.RowState.DONE, prepare.state);
        assertEquals("3 kimlik hazır", prepare.summary);
        assertEquals(4200, prepare.durationMs);
        assertEquals(TaskStep.SURFACE, b.currentStep());
        assertEquals(2, b.stepPosition());
    }

    @Test
    void aSkippedStepIsShownAsSkippedWithItsReasonAndWasNeverRunning() {
        TaskBoard b = started();
        // The runner reports a skipped step with a finish and no start.
        b.onStepFinished(TaskStep.AGENT, StepOutcome.skipped("Atlandı: AI modeli yapılandırılmamış"));

        TaskBoard.Row agent = rowOf(b, TaskStep.AGENT);
        assertEquals(TaskBoard.RowState.SKIPPED, agent.state);
        assertEquals("Atlandı: AI modeli yapılandırılmamış", agent.summary);
        assertNull(b.currentStep());
    }

    @Test
    void aFailedStepIsShownAsFailedNotAsFinishedWithoutFindings() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.AGENT);
        b.onStepFinished(TaskStep.AGENT, StepOutcome.failed("AI modeline ulaşılamadı"));
        assertEquals(TaskBoard.RowState.FAILED, stateOf(b, TaskStep.AGENT));
        assertEquals(1, b.failedCount());
    }

    @Test
    void howAStepEndedIsWrittenIntoTheLogSoAFailureDoesNotScrollByUnseen() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.AGENT);
        b.onStepProgress(TaskStep.AGENT, "uç nokta 3 / 25");
        long before = b.linesSeen();
        b.onStepFinished(TaskStep.AGENT, StepOutcome.failed("AI modeline ulaşılamadı"));

        List<String> lines = b.recentLines(10);
        String last = lines.get(lines.size() - 1);
        assertTrue(last.endsWith("AI modeline ulaşılamadı"), last);
        assertTrue(last.contains(burp.i18n.I18n.t(TaskStep.AGENT.labelKey())), last);
        assertEquals(before + 1, b.linesSeen());
        // It is history, not "what is being done now".
        assertEquals("uç nokta 3 / 25", b.nowLine());
    }

    // ------------------------------------------------------------------ findings

    @Test
    void findingsAreSplitIntoConfirmedAndToReview() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.ACCESS);
        Finding sure = finding("BOLA", false);
        Finding lead = finding("Horizontal BOLA", true);
        b.onStepFinished(TaskStep.ACCESS, StepOutcome.done("1 doğrulandı · 1 incele", Arrays.asList(sure, lead)));

        assertEquals(1, b.confirmed().size());
        assertSame(sure, b.confirmed().get(0));
        assertEquals(1, b.review().size());
        assertSame(lead, b.review().get(0));
    }

    @Test
    void aFindingMarkedFalsePositiveIsNeverShown() {
        TaskBoard b = started();
        Finding refuted = finding("BOLA", false);
        refuted.setFalsePositive(true);
        b.onStepFinished(TaskStep.ACCESS, StepOutcome.done("bulgu yok", Arrays.asList(refuted)));
        assertTrue(b.confirmed().isEmpty());
        assertTrue(b.review().isEmpty());
    }

    @Test
    void aDismissedFindingLeavesTheShelfAndDoesNotComeBack() {
        TaskBoard b = started();
        Finding sure = finding("BOLA", false);
        Finding lead = finding("Horizontal BOLA", true);
        Finding other = finding("BOLA", false);
        b.onStepFinished(TaskStep.MATRIX, StepOutcome.done("3", Arrays.asList(sure, lead, other)));
        final AtomicInteger changes = new AtomicInteger();
        b.setOnChange(changes::incrementAndGet);

        assertTrue(b.dismiss(sure));
        assertTrue(b.dismiss(lead));
        assertEquals(2, changes.get(), "the screen must be told");
        assertEquals(1, b.confirmed().size());
        assertSame(other, b.confirmed().get(0));
        assertTrue(b.review().isEmpty());

        // A later step reporting the same object does not put it back.
        b.onStepFinished(TaskStep.ACCESS, StepOutcome.done("1", Arrays.asList(sure)));
        assertEquals(1, b.confirmed().size());
        assertFalse(b.dismiss(sure), "already gone");
        assertFalse(b.dismiss(null));
    }

    @Test
    void aFindingMarkedFalsePositiveElsewhereAfterItArrivedIsNoLongerCounted() {
        TaskBoard b = started();
        Finding f = finding("BOLA", false);
        Finding lead = finding("Horizontal BOLA", true);
        b.onStepFinished(TaskStep.ACCESS, StepOutcome.done("2", Arrays.asList(f, lead)));
        // The Findings tab marks the same object.
        f.setFalsePositive(true);
        lead.setFalsePositive(true);
        assertTrue(b.confirmed().isEmpty());
        assertTrue(b.review().isEmpty());
    }

    @Test
    void theSameFindingReportedByTwoStepsIsCountedOnce() {
        TaskBoard b = started();
        Finding f = finding("BOLA", false);
        b.onStepFinished(TaskStep.MATRIX, StepOutcome.done("1", Arrays.asList(f)));
        b.onStepFinished(TaskStep.ACCESS, StepOutcome.done("1", Arrays.asList(f)));
        assertEquals(1, b.confirmed().size());
    }

    // ------------------------------------------------------------------ the end

    @Test
    void whenTheTaskEndsTheBoardIsFinishedAndNothingIsStillRunning() {
        TaskBoard b = started();
        ScanTask task = new ScanTask(new TaskContext(null, new TaskOptions(false, true, false)),
                (step, ctx, l) -> StepOutcome.done("ok", null), b, null);
        b.begin("shop.test", false);
        task.runBlocking();

        assertEquals(TaskBoard.Phase.FINISHED, b.phase());
        assertFalse(b.wasStopped());
        assertNull(b.currentStep());
        for (TaskBoard.Row r : b.rows()) assertEquals(TaskBoard.RowState.DONE, r.state);
        assertEquals(b.rows().size(), b.stepPosition());
    }

    @Test
    void aStoppedTaskSaysSoAndTheStepsItNeverReachedAreNotShownAsWaiting() {
        TaskBoard b = new TaskBoard();
        b.begin("shop.test", false);
        final ScanTask[] holder = new ScanTask[1];
        holder[0] = new ScanTask(new TaskContext(null, new TaskOptions(false, true, false)),
                (step, ctx, l) -> {
                    if (step == TaskStep.SURFACE) holder[0].stop(); // the user presses Stop during the 2nd step
                    return StepOutcome.done("ok", null);
                }, b, null);
        holder[0].runBlocking();

        assertEquals(TaskBoard.Phase.FINISHED, b.phase());
        assertTrue(b.wasStopped());
        assertEquals(TaskBoard.RowState.DONE, stateOf(b, TaskStep.PREPARE));
        assertEquals(TaskBoard.RowState.STOPPED, stateOf(b, TaskStep.SURFACE));
        assertEquals(TaskBoard.RowState.NOT_RUN, stateOf(b, TaskStep.MATRIX));
        assertEquals(TaskBoard.RowState.NOT_RUN, stateOf(b, TaskStep.ACCESS));
        assertEquals(TaskBoard.RowState.NOT_RUN, stateOf(b, TaskStep.AGENT));
    }

    @Test
    void aLateLineAfterTheEndDoesNotBringTheTaskBackToLife() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.PREPARE);
        b.onStepFinished(TaskStep.PREPARE, StepOutcome.done("ok", null));
        b.onTaskFinished(new TaskSummary(new java.util.LinkedHashMap<TaskStep, StepOutcome>(),
                new ArrayList<Finding>(), false, 10));

        b.onStepStarted(TaskStep.SURFACE);
        b.onStepProgress(TaskStep.SURFACE, "geç gelen satır");

        assertEquals(TaskBoard.Phase.FINISHED, b.phase());
        assertNull(b.currentStep());
        assertNotEquals(TaskBoard.RowState.RUNNING, stateOf(b, TaskStep.SURFACE));
    }

    @Test
    void aStepThatIsNotInThePlanIsIgnoredInsteadOfBreakingTheScreen() {
        TaskBoard b = new TaskBoard();
        b.begin("shop.test", false);
        b.onTaskStarted(Arrays.asList(TaskStep.PREPARE, TaskStep.AGENT));
        b.onStepStarted(TaskStep.HEURISTIC);
        b.onStepStatus(TaskStep.HEURISTIC, "1 / 2");
        b.onStepFinished(TaskStep.HEURISTIC, StepOutcome.done("x", null));
        assertEquals(2, b.rows().size());
        assertNull(b.currentStep());
    }

    @Test
    void resetReturnsToTheStartCardAndForgetsTheLastTask() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.PREPARE);
        b.onStepProgress(TaskStep.PREPARE, "x");
        b.onStepFinished(TaskStep.PREPARE, StepOutcome.done("ok", Arrays.asList(finding("BOLA", false))));
        b.reset();

        assertEquals(TaskBoard.Phase.IDLE, b.phase());
        assertTrue(b.rows().isEmpty());
        assertTrue(b.confirmed().isEmpty());
        assertEquals("", b.nowLine());
        assertEquals(0, b.logSize());
    }

    // ------------------------------------------------------------------ time and notifications

    @Test
    void elapsedTimeRunsWhileTheTaskRunsAndFreezesWhenItEnds() {
        final AtomicLong clock = new AtomicLong(1000);
        TaskBoard b = new TaskBoard(clock::get);
        b.begin("shop.test", false);
        b.onTaskStarted(PLAN);
        clock.set(6000);
        assertEquals(5000, b.elapsedMs());

        b.onTaskFinished(new TaskSummary(new java.util.LinkedHashMap<TaskStep, StepOutcome>(),
                new ArrayList<Finding>(), false, 5000));
        clock.set(60000);
        assertEquals(5000, b.elapsedMs());
    }

    @Test
    void theScreenIsToldAboutEveryChangeAndAFailingScreenDoesNotStopTheBoard() {
        TaskBoard b = new TaskBoard();
        final AtomicInteger calls = new AtomicInteger();
        b.setOnChange(() -> { calls.incrementAndGet(); throw new IllegalStateException("screen is gone"); });

        b.begin("shop.test", false);
        b.onTaskStarted(PLAN);
        b.onStepStarted(TaskStep.PREPARE);
        b.onStepProgress(TaskStep.PREPARE, "x");

        assertEquals(4, calls.get());
        assertEquals("x", b.nowLine());
    }

    /** A model's "confirmed" with no deterministic check behind it is a lead to verify, not a proven finding. */
    @Test
    void aFindingOnlyAModelConfirmedIsShownForReview() {
        TaskBoard b = started();
        b.onStepStarted(TaskStep.AGENT);
        Finding modelOnly = finding("Broken Function Level Authorization", false);
        modelOnly.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        Finding proven = finding("BOLA (Ground-Truth)", false);
        proven.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        proven.markDeterministicProof();
        b.onStepFinished(TaskStep.AGENT, StepOutcome.done("2", Arrays.asList(modelOnly, proven)));

        assertEquals(Arrays.asList(proven), b.confirmed(), "only the finding a deterministic check proved counts as confirmed");
        assertEquals(Arrays.asList(modelOnly), b.review());
    }

    @Test
    void onlyStandaloneCountersShareAShape() {
        assertEquals("Matris: #/# bitti", TaskBoard.shapeOf("Matris: 12/19 bitti"));
        assertEquals("Matris: #/#", TaskBoard.shapeOf("Matris: 3 / 19"));
        assertEquals("GET /api/12/19", TaskBoard.shapeOf("GET /api/12/19"));
        assertEquals("v1.2/3", TaskBoard.shapeOf("v1.2/3"));
        assertEquals("12/19.5", TaskBoard.shapeOf("12/19.5"));
        char[] digits = new char[300_000];
        java.util.Arrays.fill(digits, '0');
        String longRun = new String(digits);
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(3),
                () -> assertEquals(longRun, TaskBoard.shapeOf(longRun)));
    }
}
