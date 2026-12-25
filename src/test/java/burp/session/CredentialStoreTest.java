package burp.session;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** The cipher only; the key is put in by hand so that no test touches the keychain. */
class CredentialStoreTest {

    private static CredentialStore store(int seed) throws Exception {
        CredentialStore s = new CredentialStore(null, null);
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) seed);
        Field f = CredentialStore.class.getDeclaredField("key");
        f.setAccessible(true);
        f.set(s, new SecretKeySpec(k, "AES"));
        return s;
    }

    @Test void whatIsSealedOpensOnlyUnchangedAndWithTheSameKey() throws Exception {
        CredentialStore s = store(1);
        byte[] plain = "parola".getBytes(), sealed = s.seal(plain);
        assertArrayEquals(plain, s.open(sealed));
        assertFalse(Arrays.equals(sealed, s.seal(plain)), "a nonce is never used twice");
        assertThrows(Exception.class, () -> store(2).open(sealed));
        byte[] changed = sealed.clone();
        changed[20] ^= 1;
        assertThrows(Exception.class, () -> s.open(changed));
        assertThrows(Exception.class, () -> s.open(new byte[5]));
        assertArrayEquals(new byte[0], s.open(s.seal(new byte[0])));
        assertEquals("şifre", s.decrypt(s.encrypt("şifre")));
    }
}
