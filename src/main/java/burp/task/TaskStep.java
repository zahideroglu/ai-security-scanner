package burp.task;

/**
 * The steps of a scan task, in the order they run. One task = one target, one worker, one step at a time —
 * the steps used to be separate campaigns fired at the host simultaneously, each in its own tab.
 *
 * @author Zahid Eroglu
 */
public enum TaskStep {
    /** Scope is settled; sign in with the login profiles and work out one usable identity per role. */
    PREPARE("task.step.prepare"),
    /** Read-only walk of the app with each identity, so the later steps see what only signed-in users reach. */
    CRAWL("task.step.crawl"),
    /** The endpoints to test (site map + proxy history) and the AI-application framework fingerprint. */
    SURFACE("task.step.surface"),
    /** Role × endpoint authorization matrix. */
    MATRIX("task.step.matrix"),
    /** Single-identity IDOR, cross-owner BOLA and chained BOLA over one ownership model. */
    ACCESS("task.step.access"),
    /** The opt-in deterministic module engine (Settings: heuristic layer). Listed only when enabled. */
    HEURISTIC("task.step.heuristic"),
    /** The AI agent: over the ownership model, then endpoint by endpoint. */
    AGENT("task.step.agent");

    private final String labelKey;

    TaskStep(String labelKey) { this.labelKey = labelKey; }

    /** i18n key of the step's display name. */
    public String labelKey() { return labelKey; }
}
