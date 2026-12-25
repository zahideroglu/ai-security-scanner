package burp.chat;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ReplyParserTest {

    @Test void readsWhatIsSaidAndTheCalls() {
        ReplyParser r = ReplyParser.parse("{\"say\":\"Bakıyorum\",\"calls\":[{\"tool\":\"read\",\"args\":{\"id\":\"h1\"}},{\"tool\":\"findings\"}]}");
        assertEquals("Bakıyorum", r.say);
        assertEquals(2, r.calls.size());
        assertEquals("h1", r.calls.get(0).args.getString("id"));
        assertFalse(r.malformed);
    }

    @Test void plainTextIsAnAnswer() {
        ReplyParser r = ReplyParser.parse("Uç {id} ile çalışıyor.");
        assertEquals("Uç {id} ile çalışıyor.", r.say);
        assertTrue(r.calls.isEmpty());
        assertFalse(r.malformed);
    }

    @Test void acceptsASingleCallInACodeFenceAfterThinking() {
        ReplyParser r = ReplyParser.parse("<think>{\"tool\":\"send\"}</think>Önce okuyayım\n```json\n{\"tool\":\"read\",\"args\":{}}\n```");
        assertEquals(1, r.calls.size());
        assertEquals("read", r.calls.get(0).tool);
        assertEquals("Önce okuyayım", r.say);
    }

    @Test void aBrokenCallIsNotTakenAsAnAnswer() {
        assertTrue(ReplyParser.parse("{\"say\":\"x\",\"calls\":[{\"tool\":\"send\",\"args\":{").malformed);
        assertTrue(ReplyParser.parse("").malformed);
        assertTrue(ReplyParser.parse(null).malformed);
        assertTrue(ReplyParser.parse("{\"calls\":[{\"args\":{}}]}").malformed);
    }

    @Test void moreThanFiveCallsAreDroppedAndCounted() {
        StringBuilder b = new StringBuilder("{\"calls\":[");
        for (int i = 0; i < 7; i++) b.append(i > 0 ? "," : "").append("{\"tool\":\"t").append(i).append("\"}");
        ReplyParser r = ReplyParser.parse(b.append("]}").toString());
        assertEquals(5, r.calls.size());
        assertEquals(2, r.dropped);
    }
}
