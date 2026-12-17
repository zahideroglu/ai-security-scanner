package burp;

import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class GatewayTokenClientTest {

    private GatewayTokenClient client() {
        return new GatewayTokenClient("https://sso.example/token", "https://gw.example/chat",
                "u", "p", "c", "s", "subj", 10, false);
    }

    @Test
    void noEnvelopeByDefault() {
        GatewayTokenClient g = client();
        JSONObject inner = new JSONObject().put("model", "m");
        assertEquals(inner.toString(), g.wrapPayload(inner));
    }

    @Test
    void envelopeWhenCodeConfigured() {
        GatewayTokenClient g = client();
        g.setEndpointCode("CHAT");
        JSONObject wrapped = new JSONObject(g.wrapPayload(new JSONObject().put("model", "m")));
        assertEquals("CHAT", wrapped.getString("endpointCode"));
        assertEquals("m", new JSONObject(wrapped.getString("jsonData")).getString("model"));
    }

    @Test
    void modelIsConfigurable() {
        GatewayTokenClient g = client();
        g.setModel("  my-model ");
        assertEquals("my-model", g.getModel());
    }
}
