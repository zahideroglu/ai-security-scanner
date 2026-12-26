package burp.task;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/** Small helpers around {@link TaskListener}. */
public final class TaskListeners {

    private TaskListeners() {}

    /**
     * {@code delegate}, plus {@code atEnd} run exactly once when the task has ended — also when the delegate
     * itself throws there. Used to give back what was taken for the length of a task.
     */
    public static TaskListener thenRun(final TaskListener delegate, final Runnable atEnd) {
        final AtomicBoolean ran = new AtomicBoolean();
        return new TaskListener() {
            @Override public void onTaskStarted(List<TaskStep> plan) { delegate.onTaskStarted(plan); }
            @Override public void onStepStarted(TaskStep step) { delegate.onStepStarted(step); }
            @Override public void onStepProgress(TaskStep step, String message) { delegate.onStepProgress(step, message); }
            @Override public void onStepStatus(TaskStep step, String status) { delegate.onStepStatus(step, status); }
            @Override public void onStepFinished(TaskStep step, StepOutcome outcome) { delegate.onStepFinished(step, outcome); }
            @Override public void onTaskFinished(TaskSummary summary) {
                try {
                    delegate.onTaskFinished(summary);
                } finally {
                    if (ran.compareAndSet(false, true)) atEnd.run();
                }
            }
        };
    }
}
