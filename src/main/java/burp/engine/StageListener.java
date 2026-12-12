package burp.engine;

/**
 * Callback interface the UI implements to observe the detection pipeline.
 *
 * All callbacks are invoked from the pipeline's background worker thread and must not block.
 * UI implementations MUST marshal to the EDT (SwingUtilities.invokeLater) themselves.
 *
 * @author Zahid Eroglu
 */
public interface StageListener {

    /** A stage is about to run. */
    void onStageStart(DetectionStage stage);

    /** Free-form progress text emitted while a stage runs. */
    void onStageProgress(DetectionStage stage, String message);

    /** A stage finished (successfully or not). */
    void onStageComplete(DetectionStage stage, StageResult result);

    /**
     * True once the user stopped this run (Stop button, tab closed). Engines poll it between requests via
     * {@link RunControl#stopped}. Default: a listener with no UI is never aborted on its own.
     */
    default boolean isAborted() { return false; }

    /** An individual active test is about to be sent (EXECUTE stage). */
    default void onTestStarted(String description, String location, String target, String payload) {}

    /** The last started active test finished with the given status. */
    default void onTestFinished(String status) {}

    /**
     * Row-id variants for PARALLEL execution: returns a stable id so the
     * matching {@link #onTestFinished2}/{@link #onTestResult} update the correct
     * row even when many probes run concurrently. Default delegates to the
     * single-row methods (returns -1).
     */
    default int onTestStarted2(String description, String location, String target, String payload) {
        onTestStarted(description, location, target, payload);
        return -1;
    }

    default void onTestFinished2(int rowId, String status) {
        onTestFinished(status);
    }

    /** Raw request/response bytes for the finished probe (for UI preview). */
    default void onTestResult(int rowId, byte[] rawRequest, byte[] rawResponse) {}

    // ----- whole-site runs (many endpoints under one observer) --------------------------------------
    // Defaults do nothing, so an engine can report site-level progress to ANY listener. These used to exist
    // only on the Swing run view, which tied every site-wide scan to that one class.

    /** A site-wide run over {@code total} endpoints is starting. */
    default void prepareSiteScan(String title, int total) {}

    /** One line for the run's log. */
    default void siteLog(String line) {}

    /** Short "where are we" text (e.g. "12 / 48"). */
    default void siteStatus(String status) {}

    /** The site-wide run ended. */
    default void siteDone(int findings, boolean abortedEarly) {}
}
