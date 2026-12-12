package burp.task;

import burp.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The result of a task: how every planned step ended and what was found.
 *
 * @author Zahid Eroglu
 */
public final class TaskSummary {

    /** Every step of the plan, in order — including the ones that were skipped or never reached. */
    public final Map<TaskStep, StepOutcome> outcomes;
    /** Findings surfaced by the task, in the order they were found. */
    public final List<Finding> findings;
    /** True when the user stopped the task before the plan was through. */
    public final boolean stopped;
    public final long durationMs;

    TaskSummary(Map<TaskStep, StepOutcome> outcomes, List<Finding> findings, boolean stopped, long durationMs) {
        this.outcomes = Collections.unmodifiableMap(new LinkedHashMap<>(outcomes));
        this.findings = Collections.unmodifiableList(new ArrayList<>(findings));
        this.stopped = stopped;
        this.durationMs = durationMs;
    }

    /** Findings that stand as verified. */
    public int confirmedCount() {
        int n = 0;
        for (Finding f : findings) if (!f.isNeedsReview() && !f.isFalsePositive()) n++;
        return n;
    }

    /** Findings that are leads for a human to check. */
    public int needsReviewCount() {
        int n = 0;
        for (Finding f : findings) if (f.isNeedsReview() && !f.isFalsePositive()) n++;
        return n;
    }

    /** How many steps ended with {@code status}. */
    public int count(StepOutcome.Status status) {
        int n = 0;
        for (StepOutcome o : outcomes.values()) if (o.status == status) n++;
        return n;
    }
}
