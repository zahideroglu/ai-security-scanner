package burp.task;

import java.util.List;

/**
 * What a task tells its observer (the task screen). Called on the task's worker thread: a Swing observer
 * must marshal to the EDT itself. An observer that throws does not stop the task.
 *
 * @author Zahid Eroglu
 */
public interface TaskListener {

    /** The task is starting; {@code plan} is every step it has, in order. */
    void onTaskStarted(List<TaskStep> plan);

    /** A step began. Not called for a step that is skipped or never reached. */
    void onStepStarted(TaskStep step);

    /** One line of "what is being done" from the running step. */
    void onStepProgress(TaskStep step, String message);

    /** Short position text from the running step (e.g. "12 / 48"). */
    default void onStepStatus(TaskStep step, String status) {}

    /** A step ended — also called, without a preceding start, for a skipped step. */
    void onStepFinished(TaskStep step, StepOutcome outcome);

    /** The task is over (finished or stopped). */
    void onTaskFinished(TaskSummary summary);
}
