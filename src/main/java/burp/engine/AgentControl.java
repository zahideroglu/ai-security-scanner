package burp.engine;

import java.util.Locale;

/**
 * How much the AI agent may do on its own: the control mode, the per-tool approval policy and the effort
 * level. Burp AI lets the tester choose how far its agent goes; this is the same choice for a local model or
 * your own API key.
 *
 * <p>The decision here comes AFTER {@link AgentRequestGuard} and the Burp scope check: a request those refuse
 * is never sent, whatever the mode. The mode only decides whether a request they allow goes out at once, is
 * shown to the tester first, or is not sent.
 *
 * Pure and static — unit-tested without Burp.
 */
public final class AgentControl {

    private AgentControl() {}

    /** The agent's freedom for one run. */
    public enum Mode {
        /** Every request the agent wants to send is shown to the tester first. */
        MANUAL,
        /** Reads (GET, HEAD, OPTIONS, no method override) go out at once; anything that can change state asks. */
        SMART,
        /** Every request the guard and the scope allow goes out at once. */
        AUTONOMOUS
    }

    /** A per-tool override of the mode. */
    public enum ToolPolicy {
        /** Follow the mode. */
        MODE,
        /** Always ask before this tool sends. */
        ASK,
        /** Never ask for this tool (the guard and the scope still apply). */
        AUTO,
        /** This tool is switched off. */
        OFF
    }

    /** How hard the agent works on one endpoint: scales the step budget. */
    public enum Effort {
        LOW(0.5), MEDIUM(1.0), HIGH(2.0);

        final double factor;
        Effort(double factor) { this.factor = factor; }
    }

    /** What happens to one request the guard allowed. */
    public enum Verdict { SEND, ASK, REFUSE }

    /** Smallest step budget at any effort: fewer steps cannot compare a test response with the baseline. */
    public static final int MIN_STEPS = 4;
    /** Largest step budget at any effort, so a typo in the settings cannot start an endless run. */
    public static final int MAX_STEPS = 100;

    /**
     * @param mode     the run's control mode (null is read as {@link Mode#SMART})
     * @param policy   the sending tool's policy (null is read as {@link ToolPolicy#MODE})
     * @param readOnly true when every method the server could act on is a read
     *                 ({@link AgentRequestGuard.Decision#readOnly})
     */
    public static Verdict decide(Mode mode, ToolPolicy policy, boolean readOnly) {
        ToolPolicy p = policy == null ? ToolPolicy.MODE : policy;
        switch (p) {
            case OFF:  return Verdict.REFUSE;
            case ASK:  return Verdict.ASK;
            case AUTO: return Verdict.SEND;
            default:   break;
        }
        Mode m = mode == null ? Mode.SMART : mode;
        switch (m) {
            case MANUAL:     return Verdict.ASK;
            case AUTONOMOUS: return Verdict.SEND;
            default:         return readOnly ? Verdict.SEND : Verdict.ASK;
        }
    }

    /** The step budget for {@code baseSteps} (the "max steps" setting; 0 or less means 20) at {@code effort}. */
    public static int stepBudget(int baseSteps, Effort effort) {
        int base = baseSteps > 0 ? baseSteps : 20;
        double f = effort == null ? 1.0 : effort.factor;
        int steps = (int) Math.round(base * f);
        return Math.max(MIN_STEPS, Math.min(MAX_STEPS, steps));
    }

    public static Mode parseMode(String s) {
        try { return Mode.valueOf(norm(s)); } catch (Exception e) { return Mode.SMART; }
    }

    public static ToolPolicy parsePolicy(String s) {
        try { return ToolPolicy.valueOf(norm(s)); } catch (Exception e) { return ToolPolicy.MODE; }
    }

    public static Effort parseEffort(String s) {
        try { return Effort.valueOf(norm(s)); } catch (Exception e) { return Effort.MEDIUM; }
    }

    private static String norm(String s) {
        return s == null ? "" : s.trim().toUpperCase(Locale.ROOT);
    }
}
