package burp.engine;

import burp.engine.AgentControl.Effort;
import burp.engine.AgentControl.Mode;
import burp.engine.AgentControl.ToolPolicy;
import burp.engine.AgentControl.Verdict;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AgentControlTest {

    @Test
    void manualAsksForEverything() {
        assertEquals(Verdict.ASK, AgentControl.decide(Mode.MANUAL, ToolPolicy.MODE, true));
        assertEquals(Verdict.ASK, AgentControl.decide(Mode.MANUAL, ToolPolicy.MODE, false));
    }

    @Test
    void smartSendsReadsAndAsksForWrites() {
        assertEquals(Verdict.SEND, AgentControl.decide(Mode.SMART, ToolPolicy.MODE, true));
        assertEquals(Verdict.ASK, AgentControl.decide(Mode.SMART, ToolPolicy.MODE, false));
    }

    @Test
    void autonomousSendsWhatTheGuardAllowed() {
        assertEquals(Verdict.SEND, AgentControl.decide(Mode.AUTONOMOUS, ToolPolicy.MODE, false));
    }

    @Test
    void toolPolicyOverridesTheMode() {
        assertEquals(Verdict.ASK, AgentControl.decide(Mode.AUTONOMOUS, ToolPolicy.ASK, true));
        assertEquals(Verdict.SEND, AgentControl.decide(Mode.MANUAL, ToolPolicy.AUTO, false));
        assertEquals(Verdict.REFUSE, AgentControl.decide(Mode.AUTONOMOUS, ToolPolicy.OFF, true));
    }

    @Test
    void nullsFallBackToSmartAndFollowMode() {
        assertEquals(Verdict.SEND, AgentControl.decide(null, null, true));
        assertEquals(Verdict.ASK, AgentControl.decide(null, null, false));
    }

    @Test
    void effortScalesTheStepBudgetWithinLimits() {
        assertEquals(10, AgentControl.stepBudget(20, Effort.LOW));
        assertEquals(20, AgentControl.stepBudget(20, Effort.MEDIUM));
        assertEquals(40, AgentControl.stepBudget(20, Effort.HIGH));
        assertEquals(20, AgentControl.stepBudget(0, Effort.MEDIUM), "0 means the default of 20");
        assertEquals(AgentControl.MIN_STEPS, AgentControl.stepBudget(3, Effort.LOW));
        assertEquals(AgentControl.MAX_STEPS, AgentControl.stepBudget(80, Effort.HIGH));
    }

    @Test
    void parsingIsForgiving() {
        assertEquals(Mode.MANUAL, AgentControl.parseMode(" manual "));
        assertEquals(Mode.SMART, AgentControl.parseMode("nonsense"));
        assertEquals(Mode.SMART, AgentControl.parseMode(null));
        assertEquals(Effort.HIGH, AgentControl.parseEffort("high"));
        assertEquals(Effort.MEDIUM, AgentControl.parseEffort(""));
        assertEquals(ToolPolicy.OFF, AgentControl.parsePolicy("off"));
        assertEquals(ToolPolicy.MODE, AgentControl.parsePolicy("?"));
    }
}
