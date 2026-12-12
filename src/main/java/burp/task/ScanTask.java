package burp.task;

import burp.Finding;
import burp.engine.DetectionStage;
import burp.engine.RunControl;
import burp.engine.StageListener;
import burp.engine.StageResult;
import burp.i18n.I18n;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;

/**
 * One scan of one target: the plan's steps, one after another, on a single worker thread.
 *
 * <p>The rules this class owns (and its tests pin down):
 * <ul>
 *   <li><b>Order.</b> Steps run in plan order and never overlap — the host sees one line of work, not four.</li>
 *   <li><b>Skip.</b> A step that cannot do anything under the task's options ({@link TaskPlan#skipReason})
 *       is reported as skipped and its executor is never called.</li>
 *   <li><b>Failure is local.</b> A step that throws is recorded as failed and the next step still runs.</li>
 *   <li><b>Stop.</b> After {@link #stop()} the running step sees {@code isAborted()} and no further step
 *       starts. Unloading the extension ({@link RunControl#stopAll}) has the same effect.</li>
 * </ul>
 *
 * It knows nothing about scanning; the work is the {@link StepExecutor}'s.
 *
 * @author Zahid Eroglu
 */
public final class ScanTask {

    private final TaskContext ctx;
    private final List<TaskStep> plan;
    private final StepExecutor executor;
    private final TaskListener listener;
    private final PrintWriter err; // may be null

    private volatile boolean stopRequested = false;
    private volatile boolean running = false;
    private volatile boolean started = false;

    public ScanTask(TaskContext ctx, StepExecutor executor, TaskListener listener, PrintWriter err) {
        if (ctx == null || executor == null || listener == null) {
            throw new IllegalArgumentException("ctx, executor and listener are required");
        }
        this.ctx = ctx;
        this.plan = TaskPlan.stepsFor(ctx.options);
        this.executor = executor;
        this.listener = listener;
        this.err = err;
    }

    /** The steps this task has, in order. */
    public List<TaskStep> plan() { return plan; }

    public TaskContext context() { return ctx; }

    /** Run the task on its own daemon thread and return at once. A task runs only once. */
    public synchronized void start() {
        if (started) return;
        started = true;
        running = true; // visible to the caller before the worker gets scheduled
        Thread t = new Thread(this::run, "scan-task");
        t.setDaemon(true);
        t.start();
    }

    /** Ask the task to stop: the running step is told, and no further step starts. */
    public void stop() { stopRequested = true; }

    public boolean isStopped() { return stopRequested || RunControl.isStoppingAll(); }

    public boolean isRunning() { return running; }

    /** Run the task on the CALLING thread and return its summary when it is over. A task runs only once. */
    public TaskSummary runBlocking() {
        synchronized (this) {
            if (started) throw new IllegalStateException("task already started");
            started = true;
        }
        return run();
    }

    // ------------------------------------------------------------------ the run

    private TaskSummary run() {
        running = true;
        long t0 = System.currentTimeMillis();
        Map<TaskStep, StepOutcome> outcomes = new LinkedHashMap<>();
        List<Finding> findings = new ArrayList<>();
        try {
            tell(() -> listener.onTaskStarted(plan));
            for (final TaskStep step : plan) {
                if (isStopped()) {
                    outcomes.put(step, StepOutcome.notRun());
                    continue;
                }
                String skipKey = TaskPlan.skipReason(step, ctx.options);
                if (skipKey != null) {
                    final StepOutcome skipped = StepOutcome.skipped(I18n.t(skipKey));
                    outcomes.put(step, skipped);
                    tell(() -> listener.onStepFinished(step, skipped));
                    continue;
                }
                final StepOutcome outcome = runStep(step);
                outcomes.put(step, outcome);
                findings.addAll(outcome.findings);
                tell(() -> listener.onStepFinished(step, outcome));
            }
        } finally {
            running = false;
        }
        final TaskSummary summary = new TaskSummary(outcomes, findings, isStopped(),
                System.currentTimeMillis() - t0);
        tell(() -> listener.onTaskFinished(summary));
        return summary;
    }

    private StepOutcome runStep(final TaskStep step) {
        tell(() -> listener.onStepStarted(step));
        long t0 = System.currentTimeMillis();
        StepOutcome outcome;
        try {
            outcome = executor.execute(step, ctx, new StepProgress(step));
            if (outcome == null) outcome = StepOutcome.failed(I18n.t("task.step.failed"));
        } catch (CancellationException stoppedMidRequest) {
            // The rate limiter throws this when the run is cancelled while waiting for a slot.
            outcome = StepOutcome.stopped(I18n.t("task.step.stopped"), null);
        } catch (Exception e) {
            // The detail goes to the extension's error stream; the step row gets a plain line.
            if (err != null) {
                err.println("[task] step " + step + " failed: " + e);
                e.printStackTrace(err);
            }
            outcome = StepOutcome.failed(I18n.t("task.step.failed"));
        }
        // A step that returned normally after Stop was pressed did not finish its work.
        if (isStopped() && outcome.status == StepOutcome.Status.DONE) {
            outcome = outcome.withStatus(StepOutcome.Status.STOPPED);
        }
        return outcome.withDuration(System.currentTimeMillis() - t0);
    }

    /** Observer calls never break the run. */
    private void tell(Runnable r) {
        try {
            r.run();
        } catch (Exception e) {
            if (err != null) err.println("[task] listener error: " + e);
        }
    }

    // ------------------------------------------------------------------ what the engines see

    /**
     * The {@link StageListener} handed to a step's engines: their stage chatter becomes the step's progress
     * lines, and their "should I stop?" is the task's stop flag.
     */
    private final class StepProgress implements StageListener {
        private final TaskStep step;

        StepProgress(TaskStep step) { this.step = step; }

        @Override public boolean isAborted() { return isStopped(); }

        @Override public void onStageStart(DetectionStage stage) { }

        @Override public void onStageProgress(DetectionStage stage, String message) { progress(message); }

        @Override public void onStageComplete(DetectionStage stage, StageResult result) {
            if (result != null) progress(result.summary);
        }

        @Override public void siteLog(String line) { progress(line); }

        @Override public void siteStatus(final String status) {
            if (status != null && !status.trim().isEmpty()) tell(() -> listener.onStepStatus(step, status.trim()));
        }

        private void progress(final String message) {
            if (message == null || message.trim().isEmpty()) return;
            tell(() -> listener.onStepProgress(step, message.trim()));
        }
    }
}
