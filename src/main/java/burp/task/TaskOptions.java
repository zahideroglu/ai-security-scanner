package burp.task;

/**
 * What the user chose when starting a task. Immutable: a running task cannot be talked into more than it
 * was started with.
 *
 * @author Zahid Eroglu
 */
public final class TaskOptions {

    /** False = read-only (GET/HEAD/OPTIONS). True only after the user affirmed a test environment. */
    public final boolean testEnvConsent;
    /** An AI endpoint is configured. */
    public final boolean aiConfigured;
    /** The opt-in deterministic module engine is enabled in Settings (and its intrusive tests were confirmed). */
    public final boolean heuristicEnabled;

    /**
     * A model is configured but the connection check just before the start failed. Then {@link #aiConfigured}
     * is false (nothing waits minutes on a dead model) and the plan says why the agent will not run.
     */
    public final boolean aiUnreachable;

    public TaskOptions(boolean testEnvConsent, boolean aiConfigured, boolean heuristicEnabled) {
        this(testEnvConsent, aiConfigured, heuristicEnabled, false);
    }

    public TaskOptions(boolean testEnvConsent, boolean aiConfigured, boolean heuristicEnabled, boolean aiUnreachable) {
        this.testEnvConsent = testEnvConsent;
        this.aiConfigured = aiConfigured && !aiUnreachable;
        this.heuristicEnabled = heuristicEnabled;
        this.aiUnreachable = aiUnreachable;
    }

    /** The default: read-only, no AI, heuristic layer off. */
    public static TaskOptions readOnly() { return new TaskOptions(false, false, false); }
}
