package burp.authz;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** "A read B's object" is a finding only when A and B are provably different accounts. */
class DistinctAccountEvidenceTest {

    private static final String OBJ1 = "accounts|101", OBJ2 = "accounts|102";

    private static Map<String, String> accounts(String... roleThenUser) {
        Map<String, String> m = new HashMap<>();
        for (int i = 0; i + 1 < roleThenUser.length; i += 2) m.put(roleThenUser[i], roleThenUser[i + 1]);
        return m;
    }

    @Test
    void oneAccountSeenThroughASecondSessionIsNotProvenDistinct() {
        // The tester browsed as Alice (history identity "session-1") and has a login profile for Alice too.
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(accounts("alice", "alice@x"));
        ev.record("session-1", OBJ1, "alice", true);
        ev.record("session-1", OBJ2, "alice", true);
        assertNull(ev.proof("alice", "session-1", OBJ1), "granted everywhere, nothing tells the two apart");
    }

    @Test
    void anAuthorizationDenialOnAnotherObjectProvesADifferentAccount() {
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(null);
        ev.record("session-1", OBJ1, "bob", true);    // the leak
        ev.record("session-1", OBJ2, "bob", false);   // correctly refused elsewhere → bob is not the owner
        assertEquals("denied", ev.proof("bob", "session-1", OBJ1));
    }

    @Test
    void twoDifferentLoginAccountsReadingTheSameObjectIsProof() {
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(
                accounts("alice", "alice@x", "bob", "bob@x"));
        ev.record("session-1", OBJ1, "alice", true);
        ev.record("session-1", OBJ1, "bob", true);
        assertEquals("corroborated:bob", ev.proof("alice", "session-1", OBJ1));
        assertEquals("corroborated:alice", ev.proof("bob", "session-1", OBJ1));
    }

    @Test
    void theSameUsernameUnderTwoRoleNamesIsOneAccount() {
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(
                accounts("alice", "Alice@x", "alice-copy", "alice@x"));
        ev.record("session-1", OBJ1, "alice", true);
        ev.record("session-1", OBJ1, "alice-copy", true);
        assertFalse(ev.distinctAccounts("alice", "alice-copy"));
        assertNull(ev.proof("alice", "session-1", OBJ1));
    }

    @Test
    void oppositeVerdictsOnOneObjectTellTwoIdentitiesApart() {
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(null);
        ev.record("session-1", OBJ2, "x", true);
        ev.record("session-1", OBJ2, "y", false);
        assertTrue(ev.distinctAccounts("x", "y"));
        ev.record("session-9", "orders|7", "x", true);
        ev.record("session-9", "orders|7", "y", true);
        assertEquals("corroborated:y", ev.proof("x", "session-9", "orders|7"));
    }

    @Test
    void disjointIdentityDataInTheirOwnObjectsIsProof() {
        ScenarioAccessTester.Evidence ev = new ScenarioAccessTester.Evidence(null);
        ev.setIdentityTokens("a", new HashSet<>(Arrays.asList("alice@x.example", "cust-1001")));
        ev.setIdentityTokens("b", new HashSet<>(Arrays.asList("bob@x.example", "cust-2002")));
        ev.record("b", OBJ1, "a", true);
        assertEquals("identity", ev.proof("a", "b", OBJ1));

        // two sessions of one account share identity data → not proven
        ev.setIdentityTokens("c", new HashSet<>(Arrays.asList("alice@x.example", "cust-1001", "tr33...")));
        ev.record("c", OBJ2, "a", true);
        assertNull(ev.proof("a", "c", OBJ2));
    }
}
