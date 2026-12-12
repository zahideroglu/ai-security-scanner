package burp.task;

import burp.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * How one step ended.
 *
 * @author Zahid Eroglu
 */
public final class StepOutcome {

    public enum Status {
        /** Ran to the end. */
        DONE,
        /** Not applicable under the task's options (e.g. no AI configured); nothing was sent. */
        SKIPPED,
        /** Threw. The task went on with the next step. */
        FAILED,
        /** The user stopped the task while this step was running. */
        STOPPED,
        /** The task was stopped before this step's turn. */
        NOT_RUN
    }

    public final Status status;
    /** One line for the step row, already localized. */
    public final String summary;
    /** Findings this step surfaced (never null). */
    public final List<Finding> findings;
    public final long durationMs;

    private StepOutcome(Status status, String summary, List<Finding> findings, long durationMs) {
        this.status = status;
        this.summary = summary == null ? "" : summary;
        this.findings = findings == null ? Collections.<Finding>emptyList()
                : Collections.unmodifiableList(new ArrayList<>(findings));
        this.durationMs = durationMs;
    }

    public static StepOutcome done(String summary, List<Finding> findings) {
        return new StepOutcome(Status.DONE, summary, findings, 0);
    }
    public static StepOutcome skipped(String reason) { return new StepOutcome(Status.SKIPPED, reason, null, 0); }
    public static StepOutcome failed(String summary) { return new StepOutcome(Status.FAILED, summary, null, 0); }
    public static StepOutcome stopped(String summary, List<Finding> findings) {
        return new StepOutcome(Status.STOPPED, summary, findings, 0);
    }
    public static StepOutcome notRun() { return new StepOutcome(Status.NOT_RUN, "", null, 0); }

    StepOutcome withStatus(Status s) { return new StepOutcome(s, summary, findings, durationMs); }
    StepOutcome withDuration(long ms) { return new StepOutcome(status, summary, findings, ms); }
}
