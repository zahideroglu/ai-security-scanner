package burp.task;

/**
 * The questions a task asks before it is built, in their fixed order, and the options it then runs with.
 *
 * <p>Order: a host outside Burp's scope, then saved accounts of another site (only when the target has none of its
 * own; the task can start without them), then the intrusive heuristic tests (only when that layer is on), then
 * the test environment (only when the user picked it). A "no" to any of them means no task. Read-only stays
 * the default. The AI part never asks anything: a model that failed the connection check just before the
 * start only takes the agent step out of the plan, with its reason.
 *
 * @author Zahid Eroglu
 */
public final class TaskGate {

    private TaskGate() {}

    /** The user's answers. Each is asked only when it applies. */
    public interface Consents {
        boolean scope();

        /** False: do not start at all. Starting without the other site's accounts is a yes. */
        boolean accounts();

        boolean intrusive();

        boolean testEnvironment();
    }

    /**
     * @param aiConfigured the settings hold what a call needs ({@link AiReadiness#assess})
     * @param probe        the fresh connection check for those settings, or null when there is none
     * @return the options, or null when a confirmation was declined
     */
    public static TaskOptions decide(Consents consents, boolean testEnv, boolean heuristicOn,
                                     boolean aiConfigured, AiReadiness.Probe probe) {
        if (!consents.scope()) return null;
        if (!consents.accounts()) return null;
        if (heuristicOn && !consents.intrusive()) return null;
        if (testEnv && !consents.testEnvironment()) return null;
        boolean unreachable = aiConfigured && probe != null && !probe.reachable();
        return new TaskOptions(testEnv, aiConfigured, heuristicOn, unreachable);
    }
}
