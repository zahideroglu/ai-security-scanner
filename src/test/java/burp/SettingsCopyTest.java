package burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SettingsCopyTest {

    @Test
    void resetInPlaceKeepsTheInstanceEveryComponentHolds() {
        Settings live = Settings.getDefaults();
        live.setScanMarkerEnabled(false);
        live.setLoginProfilesJson("[{\"roleName\":\"alice\"}]");
        Settings sameReference = live; // what ScanManager / the hunter / the filter hold

        String keep = live.getLoginProfilesJson();
        live.copyFrom(Settings.getDefaults());
        live.setLoginProfilesJson(keep);

        assertSame(sameReference, live);
        assertTrue(sameReference.isScanMarkerEnabled(), "defaults are visible through the old reference");
        assertEquals("[{\"roleName\":\"alice\"}]", live.getLoginProfilesJson(), "login profiles survive a reset");
    }
}
