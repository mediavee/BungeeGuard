package me.lucko.bungeeguard.spigot;

import me.lucko.bungeeguard.backend.BungeeGuardBackend;
import me.lucko.bungeeguard.backend.TokenStore;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class BungeeCordHandshakeTest {

    private static final String VALID_TOKEN = "secret-test-token-123";
    private static final UUID PLAYER_UUID = UUID.fromString("12345678-1234-1234-1234-123456789abc");
    private static final String RAW_UUID = "12345678123412341234123456789abc";

    private static TokenStore tokenStore(String token) {
        TokenStore store = new TokenStore(new BungeeGuardBackend() {
            @Override
            public String getMessage(String key) {
                return key;
            }

            @Override
            public List<String> getTokens() {
                return Collections.singletonList(token);
            }

            @Override
            public void reloadConfig() {
            }
        });
        store.load();
        return store;
    }

    @Test
    void decodesStandard4PartHandshake() {
        String props = "[{\"name\":\"textures\",\"value\":\"abc\"},{\"name\":\"bungeeguard-token\",\"value\":\"" + VALID_TOKEN + "\"}]";
        String raw = "play.hadaria.fr\u0000127.0.0.1\u0000" + RAW_UUID + "\u0000" + props;

        BungeeCordHandshake result = BungeeCordHandshake.decodeAndVerify(raw, tokenStore(VALID_TOKEN));
        BungeeCordHandshake.Success ok = assertInstanceOf(BungeeCordHandshake.Success.class, result);

        assertEquals("play.hadaria.fr", ok.serverHostname());
        assertNull(ok.floodgateData());
        assertEquals("127.0.0.1", ok.socketAddressHostname());
        assertEquals(PLAYER_UUID, ok.uniqueId());
        assertEquals("[{\"name\":\"textures\",\"value\":\"abc\"}]", ok.propertiesJson());
        assertEquals("play.hadaria.fr\u0000127.0.0.1\u0000" + PLAYER_UUID + "\u0000[{\"name\":\"textures\",\"value\":\"abc\"}]", ok.encode());
    }

    @Test
    void decodesAndReencodes5PartFloodgateHandshake() {
        String floodgate = "^Floodgate^payload123";
        String props = "[{\"name\":\"bungeeguard-token\",\"value\":\"" + VALID_TOKEN + "\"}]";
        String raw = "play.hadaria.fr\u0000" + floodgate + "\u0000192.0.2.10\u0000" + RAW_UUID + "\u0000" + props;

        BungeeCordHandshake result = BungeeCordHandshake.decodeAndVerify(raw, tokenStore(VALID_TOKEN));
        BungeeCordHandshake.Success ok = assertInstanceOf(BungeeCordHandshake.Success.class, result);

        assertEquals("play.hadaria.fr", ok.serverHostname());
        assertEquals(floodgate, ok.floodgateData());
        assertEquals("192.0.2.10", ok.socketAddressHostname());
        assertEquals(PLAYER_UUID, ok.uniqueId());
        assertEquals("[]", ok.propertiesJson());
        assertEquals("play.hadaria.fr\u0000" + floodgate + "\u0000192.0.2.10\u0000" + PLAYER_UUID + "\u0000[]", ok.encode());
    }

    @Test
    void rejects5PartHandshakeWithoutFloodgatePrefix() {
        String props = "[{\"name\":\"bungeeguard-token\",\"value\":\"" + VALID_TOKEN + "\"}]";
        String raw = "play.hadaria.fr\u0000NotFloodgate\u0000192.0.2.10\u0000" + RAW_UUID + "\u0000" + props;

        BungeeCordHandshake result = BungeeCordHandshake.decodeAndVerify(raw, tokenStore(VALID_TOKEN));
        BungeeCordHandshake.Fail fail = assertInstanceOf(BungeeCordHandshake.Fail.class, result);
        assertEquals(BungeeCordHandshake.Fail.Reason.INVALID_HANDSHAKE, fail.reason());
    }

    @Test
    void rejects5PartFloodgateHandshakeWithWrongToken() {
        String props = "[{\"name\":\"bungeeguard-token\",\"value\":\"wrong-token\"}]";
        String raw = "play.hadaria.fr\u0000^Floodgate^payload\u0000192.0.2.10\u0000" + RAW_UUID + "\u0000" + props;

        BungeeCordHandshake result = BungeeCordHandshake.decodeAndVerify(raw, tokenStore(VALID_TOKEN));
        BungeeCordHandshake.Fail fail = assertInstanceOf(BungeeCordHandshake.Fail.class, result);
        assertEquals(BungeeCordHandshake.Fail.Reason.INCORRECT_TOKEN, fail.reason());
    }
}
