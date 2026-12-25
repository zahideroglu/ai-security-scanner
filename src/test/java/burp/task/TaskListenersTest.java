package burp.task;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TaskListenersTest {

    /** Records the events it is told about, in order. */
    private static final class Recorder implements TaskListener {
        final List<String> events = new ArrayList<>();
        boolean throwAtEnd;
        @Override public void onTaskStarted(List<TaskStep> plan) { events.add("started " + plan.size()); }
        @Override public void onStepStarted(TaskStep step) { events.add("step " + step); }
        @Override public void onStepProgress(TaskStep step, String message) { events.add("progress " + message); }
        @Override public void onStepStatus(TaskStep step, String status) { events.add("status " + status); }
        @Override public void onStepFinished(TaskStep step, StepOutcome outcome) { events.add("done " + step); }
        @Override public void onTaskFinished(TaskSummary summary) {
            events.add("finished");
            if (throwAtEnd) throw new IllegalStateException("view is gone");
        }
    }

    @Test
    void everyEventReachesTheWrappedListenerAndTheHookRunsOnlyAtTheEnd() {
        Recorder rec = new Recorder();
        int[] ran = {0};
        TaskListener l = TaskListeners.thenRun(rec, () -> ran[0]++);

        l.onTaskStarted(Arrays.asList(TaskStep.PREPARE, TaskStep.SURFACE));
        l.onStepStarted(TaskStep.PREPARE);
        l.onStepProgress(TaskStep.PREPARE, "x");
        l.onStepStatus(TaskStep.PREPARE, "1/2");
        l.onStepFinished(TaskStep.PREPARE, StepOutcome.done("ok", null));
        assertEquals(0, ran[0], "nothing is given back while the task still runs");

        l.onTaskFinished(null);

        assertEquals(Arrays.asList("started 2", "step PREPARE", "progress x", "status 1/2", "done PREPARE",
                "finished"), rec.events);
        assertEquals(1, ran[0]);
    }

    @Test
    void theHookRunsOnceEvenIfTheEndIsReportedTwice() {
        int[] ran = {0};
        TaskListener l = TaskListeners.thenRun(new Recorder(), () -> ran[0]++);
        l.onTaskFinished(null);
        l.onTaskFinished(null);
        assertEquals(1, ran[0]);
    }

    @Test
    void theHookStillRunsWhenTheWrappedListenerFailsAtTheEnd() {
        Recorder rec = new Recorder();
        rec.throwAtEnd = true;
        int[] ran = {0};
        TaskListener l = TaskListeners.thenRun(rec, () -> ran[0]++);

        assertThrows(IllegalStateException.class, () -> l.onTaskFinished(null));
        assertEquals(1, ran[0], "what was paused for the task must come back even if the view broke");
    }
}
