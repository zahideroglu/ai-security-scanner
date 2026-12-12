package burp.task;

import burp.engine.StageListener;

/**
 * Does the work of one step. The runner knows nothing about scanning — it only knows order, stop and
 * failure — so it can be tested without Burp.
 *
 * @author Zahid Eroglu
 */
public interface StepExecutor {

    /**
     * Run {@code step} on the calling thread and return when it is finished.
     *
     * @param progress where the engines report; its {@code isAborted()} turns true when the task is stopped
     * @return the outcome (null is treated as a failure)
     * @throws Exception anything; the runner records the step as failed and carries on
     */
    StepOutcome execute(TaskStep step, TaskContext ctx, StageListener progress) throws Exception;
}
