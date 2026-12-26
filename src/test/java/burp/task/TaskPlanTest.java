package burp.task;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TaskPlanTest {

    @Test
    void defaultPlanIsSixStepsInFixedOrder() {
        List<TaskStep> plan = TaskPlan.stepsFor(new TaskOptions(false, true, false));
        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX,
                TaskStep.ACCESS, TaskStep.AGENT), plan);
    }

    @Test
    void heuristicStepIsListedOnlyWhenTheLayerIsEnabledAndRunsBeforeTheAgent() {
        List<TaskStep> plan = TaskPlan.stepsFor(new TaskOptions(false, true, true));
        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX,
                TaskStep.ACCESS, TaskStep.HEURISTIC, TaskStep.AGENT), plan);
        assertFalse(TaskPlan.stepsFor(new TaskOptions(true, true, false)).contains(TaskStep.HEURISTIC),
                "test-environment consent does not switch the heuristic layer on");
    }

    @Test
    void theAgentStaysInThePlanButIsSkippedWithoutAModel() {
        TaskOptions noAi = new TaskOptions(false, false, false);
        assertTrue(TaskPlan.stepsFor(noAi).contains(TaskStep.AGENT), "listed, so the skip is visible");
        assertEquals("task.skip.noAi", TaskPlan.skipReason(TaskStep.AGENT, noAi));
        for (TaskStep s : new TaskStep[]{TaskStep.PREPARE, TaskStep.SURFACE, TaskStep.MATRIX, TaskStep.ACCESS}) {
            assertNull(TaskPlan.skipReason(s, noAi), s + " needs no AI");
        }
    }

    @Test
    void nothingIsSkippedWhenAiIsConfigured() {
        TaskOptions ai = new TaskOptions(false, true, true);
        for (TaskStep s : TaskPlan.stepsFor(ai)) assertNull(TaskPlan.skipReason(s, ai), s.toString());
    }

    @Test
    void heuristicStepNeverRunsWhileTheLayerIsOff() {
        assertEquals("task.skip.heuristicOff",
                TaskPlan.skipReason(TaskStep.HEURISTIC, new TaskOptions(true, true, false)));
    }

    @Test
    void missingOptionsMeanTheMostRestrictivePlan() {
        assertFalse(TaskPlan.stepsFor(null).contains(TaskStep.HEURISTIC));
        assertEquals("task.skip.noAi", TaskPlan.skipReason(TaskStep.AGENT, null));
        TaskContext ctx = new TaskContext(null, null);
        assertFalse(ctx.options.testEnvConsent, "no options = read-only");
        assertFalse(ctx.options.aiConfigured);
        assertFalse(ctx.options.heuristicEnabled);
    }

    @Test
    void planCannotBeEditedByItsReader() {
        List<TaskStep> plan = TaskPlan.stepsFor(TaskOptions.readOnly());
        assertThrows(UnsupportedOperationException.class, () -> plan.add(TaskStep.HEURISTIC));
    }
}
