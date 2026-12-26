package burp.authz;

import burp.IHttpRequestResponse;
import burp.authz.AccessModel.OwnedObject;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/**
 * One object is usually reachable through several endpoints: the object itself and its sub-resources
 * ({@code /accounts/6001} and {@code /accounts/6001/transactions}). Each of them has its own ownership check
 * in the application, so each has to be tested: the model used to keep only the first request it saw for an
 * object, and a missing check on the sub-resource was never looked at.
 */
class AccessModelTest {

    private static OwnedObject obj(String role, String type, String id, String endpoint) {
        return new OwnedObject(role, type, id, "path", id, mock(IHttpRequestResponse.class), endpoint);
    }

    private static List<String> endpointsOf(List<OwnedObject> objs) {
        List<String> out = new ArrayList<>();
        for (OwnedObject o : objs) out.add(o.endpoint);
        return out;
    }

    @Test
    void theSubResourceOfAnObjectIsKeptNextToTheObjectItself() {
        AccessModel m = new AccessModel();
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}"));
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}/transactions"));

        assertEquals(2, m.ownedBy("bob").size(), "both endpoints must be available for the cross-owner test");
        assertTrue(endpointsOf(m.ownedBy("bob")).contains("GET /api/accounts/{id}/transactions"));
    }

    @Test
    void theSameEndpointSeenAgainIsNotAddedTwice() {
        AccessModel m = new AccessModel();
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}"));
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}"));

        assertEquals(1, m.ownedBy("bob").size());
    }

    @Test
    void anObjectIsCountedOnceHoweverManyEndpointsReachIt() {
        AccessModel m = new AccessModel();
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}"));
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}/transactions"));
        m.add(obj("bob", "cards", "7002", "GET /api/cards/{id}"));
        m.add(obj("alice", "accounts", "5001", "GET /api/accounts/{id}"));

        assertEquals(3, m.totalObjects(), "objects, not requests");
    }

    @Test
    void theNumberOfEndpointsKeptPerObjectIsBounded() {
        AccessModel m = new AccessModel();
        for (int i = 0; i < 20; i++) m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}/sub" + i));

        assertEquals(AccessModel.MAX_ENDPOINTS_PER_OBJECT, m.ownedBy("bob").size(),
                "an id that appears everywhere must not multiply the requests without limit");
    }

    @Test
    void foreignTargetsIncludeEverySubResourceButNeverTheCallersOwnObjects() {
        AccessModel m = new AccessModel();
        m.add(obj("alice", "accounts", "5001", "GET /api/accounts/{id}"));
        m.add(obj("alice", "accounts", "5001", "GET /api/accounts/{id}/transactions"));
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}"));
        m.add(obj("bob", "accounts", "6001", "GET /api/accounts/{id}/transactions"));

        List<OwnedObject> targets = m.objectsNotOwnedBy("alice");
        assertEquals(2, targets.size());
        for (OwnedObject o : targets) {
            assertEquals("bob", o.role);
            assertEquals("6001", o.id);
        }
    }

    @Test
    void theBaselineIsTheCallersOwnObjectOnTheSameEndpointWhenThereIsOne() {
        AccessModel m = new AccessModel();
        m.add(obj("alice", "accounts", "5001", "GET /api/accounts/{id}"));
        m.add(obj("alice", "accounts", "5001", "GET /api/accounts/{id}/transactions"));

        assertEquals("GET /api/accounts/{id}/transactions",
                m.ownObjectOfType("alice", "accounts", "GET /api/accounts/{id}/transactions").endpoint);
        assertEquals("GET /api/accounts/{id}",
                m.ownObjectOfType("alice", "accounts", "GET /api/accounts/{id}").endpoint);
        assertNotNull(m.ownObjectOfType("alice", "accounts", "GET /api/accounts/{id}/limits"),
                "no own object on that endpoint: fall back to one of the same type");
        assertNull(m.ownObjectOfType("alice", "loans", "GET /api/loans/{id}"));
    }

    @Test
    void theAccessKeyTellsTheEndpointsOfOneObjectApart() {
        OwnedObject detail = obj("bob", "accounts", "6001", "GET /api/accounts/{id}");
        OwnedObject txs = obj("bob", "accounts", "6001", "GET /api/accounts/{id}/transactions");

        assertEquals(detail.key(), txs.key(), "the same object");
        assertNotEquals(detail.accessKey(), txs.accessKey(), "reached two different ways");
    }

    /** A refusal on the object itself must stay on record when its sub-resource is then served. */
    @Test
    void aRefusalOnTheObjectIsNotErasedByAGrantOnItsSubResource() {
        OwnedObject detail = obj("bob", "accounts", "6001", "GET /api/accounts/{id}");
        OwnedObject txs = obj("bob", "accounts", "6001", "GET /api/accounts/{id}/transactions");
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(null);

        ev.record("bob", detail.accessKey(), "alice", false); // the application refuses alice here
        ev.record("bob", txs.accessKey(), "alice", true);     // …and serves her the transactions

        assertEquals("denied", ev.proof("alice", "bob", txs.accessKey()),
                "alice is proven to be someone else: the grant is a cross-owner access");
    }
}
