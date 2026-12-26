package burp.task;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Which steps a task has, and which of them will not run. Pure — the launch card shows exactly this list,
 * and the runner follows it, so what the user confirms is what happens.
 *
 * @author Zahid Eroglu
 */
public final class TaskPlan {

    private TaskPlan() {}

    /**
     * The steps in running order. The heuristic step is listed only when that layer is enabled; the
     * AI-dependent steps are always listed and reported as skipped when no AI is configured, so their
     * absence is visible instead of silent.
     */
    public static List<TaskStep> stepsFor(TaskOptions o) {
        List<TaskStep> plan = new ArrayList<>();
        plan.add(TaskStep.PREPARE);
        plan.add(TaskStep.CRAWL); // needs the identities; before SURFACE so the targets include what it reaches
        plan.add(TaskStep.SURFACE);
        plan.add(TaskStep.MATRIX);
        plan.add(TaskStep.ACCESS);
        if (o != null && o.heuristicEnabled) plan.add(TaskStep.HEURISTIC);
        plan.add(TaskStep.AGENT);
        return Collections.unmodifiableList(plan);
    }

    /**
     * Why {@code step} will be skipped under {@code o} (an i18n key), or null when it runs.
     *
     * <p>Only the agent needs a model outright. The access step runs without one: cross-owner and chained
     * BOLA rest on deterministic proof (two accounts, a control request), and the one part of it that does
     * need a model — the single-identity sweep — is left out by the step itself.
     */
    public static String skipReason(TaskStep step, TaskOptions o) {
        boolean ai = o != null && o.aiConfigured;
        if (!ai && step == TaskStep.AGENT) {
            return o != null && o.aiUnreachable ? "task.skip.aiUnreachable" : "task.skip.noAi";
        }
        if (step == TaskStep.HEURISTIC && (o == null || !o.heuristicEnabled)) return "task.skip.heuristicOff";
        return null;
    }
}
