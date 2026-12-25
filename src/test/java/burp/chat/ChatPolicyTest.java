package burp.chat;

import burp.chat.ChatTool.Risk;
import burp.engine.AgentControl.Mode;
import burp.engine.AgentControl.ToolPolicy;
import burp.engine.AgentControl.Verdict;
import org.junit.jupiter.api.Test;

import static burp.chat.ChatPolicy.decide;
import static org.junit.jupiter.api.Assertions.*;

class ChatPolicyTest {

    @Test void aWriteWithoutATestEnvironmentIsAlwaysAsked() {
        for (Mode m : Mode.values()) for (ToolPolicy p : new ToolPolicy[]{ToolPolicy.MODE, ToolPolicy.ASK, ToolPolicy.AUTO, null}) {
            assertEquals(Verdict.ASK, decide(m, p, Risk.WRITE, false), m + "/" + p);
        }
        assertFalse(ChatPolicy.rememberable(Risk.WRITE, false));
        assertEquals(Verdict.ASK, decide(Mode.AUTONOMOUS, ToolPolicy.AUTO, null, true), "unknown risk");
    }

    @Test void smartAsksForScansAndWritesOnly() {
        assertEquals(Verdict.SEND, decide(Mode.SMART, null, Risk.NONE, false));
        assertEquals(Verdict.SEND, decide(Mode.SMART, null, Risk.READ, false));
        assertEquals(Verdict.ASK, decide(Mode.SMART, null, Risk.SCAN, false));
        assertEquals(Verdict.ASK, decide(null, null, Risk.WRITE, true));
    }

    @Test void manualAsksForEverythingThatSends() {
        assertEquals(Verdict.ASK, decide(Mode.MANUAL, null, Risk.READ, true));
        assertEquals(Verdict.SEND, decide(Mode.MANUAL, null, Risk.NONE, true));
        assertEquals(Verdict.SEND, decide(Mode.MANUAL, ToolPolicy.AUTO, Risk.READ, true));
    }

    @Test void autonomousSendsAndOffRefuses() {
        assertEquals(Verdict.SEND, decide(Mode.AUTONOMOUS, null, Risk.SCAN, false));
        assertEquals(Verdict.SEND, decide(Mode.AUTONOMOUS, null, Risk.WRITE, true));
        assertEquals(Verdict.REFUSE, decide(Mode.AUTONOMOUS, ToolPolicy.OFF, Risk.NONE, true));
    }
}
