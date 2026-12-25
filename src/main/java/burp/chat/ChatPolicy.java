package burp.chat;

import burp.engine.AgentControl;

/**
 * Whether one prepared call runs at once, is shown to the user first, or is refused. It comes after the request
 * guard and the scope check, never instead of them. Pure and static.
 */
public final class ChatPolicy {

    private ChatPolicy() {}

    /**
     * @param testEnv the user affirmed that the target is a test environment. Without it a state-changing request
     *                is always shown first, in every mode and whatever the tool's own setting says.
     */
    public static AgentControl.Verdict decide(AgentControl.Mode mode, AgentControl.ToolPolicy policy,
                                              ChatTool.Risk risk, boolean testEnv) {
        if (policy == AgentControl.ToolPolicy.OFF) return AgentControl.Verdict.REFUSE;
        if (risk == ChatTool.Risk.NONE) return AgentControl.Verdict.SEND;
        if (risk == null || risk == ChatTool.Risk.SCOPE || (risk == ChatTool.Risk.WRITE && !testEnv)) return AgentControl.Verdict.ASK;
        if (policy == AgentControl.ToolPolicy.ASK) return AgentControl.Verdict.ASK;
        if (policy == AgentControl.ToolPolicy.AUTO) return AgentControl.Verdict.SEND;
        AgentControl.Mode m = mode == null ? AgentControl.Mode.SMART : mode;
        if (m == AgentControl.Mode.MANUAL) return AgentControl.Verdict.ASK;
        if (m == AgentControl.Mode.AUTONOMOUS) return AgentControl.Verdict.SEND;
        return risk == ChatTool.Risk.READ ? AgentControl.Verdict.SEND : AgentControl.Verdict.ASK;
    }

    /** May "approve for this task" be offered? Not for widening the scope, nor for a write on a
     *  target nobody called a test environment. */
    public static boolean rememberable(ChatTool.Risk risk, boolean testEnv) {
        return risk != ChatTool.Risk.SCOPE && (risk != ChatTool.Risk.WRITE || testEnv);
    }
}
