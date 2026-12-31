package top.mcocet.rtc.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ProxyConfigTest {

    @TempDir
    Path tempDir;

    @Test
    void defaultValuesAreCorrect() {
        ProxyConfig cfg = ProxyConfig.parse(new String[0]);
        assertEquals("0.0.0.0", cfg.getListenHost());
        assertEquals(8443, cfg.getListenPort());
        assertEquals("127.0.0.1", cfg.getTargetHost());
        assertEquals(8080, cfg.getTargetPort());
        assertEquals("changeit", cfg.getKeystorePassword());
        assertFalse(cfg.isPemMode());
        assertFalse(cfg.isCamouflageEnabled());
        assertFalse(cfg.isCamouflageRewriteJs());
        assertEquals(ProxyConfig.CamouflageMode.ENTRY, cfg.getCamouflageMode());
        assertFalse(cfg.isCamouflageAuthMode());
        assertEquals(12, cfg.getCamouflageAuthSessionHours());
        assertEquals("/secure-entry", cfg.getCamouflageEntryPath());
        assertTrue(cfg.getCamouflageEntryHosts().isEmpty());
        assertTrue(cfg.isCamouflageHostAllowed("any.example.com"));
        assertFalse(cfg.isHelp());
        assertEquals("PKCS12", cfg.effectiveStoreType());
    }

    @Test
    void parsesShortOptionsAndInlineValues() {
        ProxyConfig cfg = ProxyConfig.parse(new String[]{
                "-p", "9443",
                "--listen-host=127.0.0.1",
                "-t", "192.168.1.50:9000",
                "--keystore=" + tempDir.resolve("custom.jks"),
                "--storepass", "pwd123",
                "--storetype", "jks",
                "-v"
        });
        assertEquals(9443, cfg.getListenPort());
        assertEquals("127.0.0.1", cfg.getListenHost());
        assertEquals("192.168.1.50", cfg.getTargetHost());
        assertEquals(9000, cfg.getTargetPort());
        assertEquals("JKS", cfg.effectiveStoreType());
        assertEquals("pwd123", cfg.getKeystorePassword());
        assertTrue(cfg.isVerbose());
        assertTrue(cfg.isAutoGenerateMode());
    }

    @Test
    void targetParsingHandlesHttpSchemeIpv6AndInvalidFormats() {
        ProxyConfig httpDefaultPort = ProxyConfig.parse(new String[]{"-t", "http://example.com"});
        assertEquals("example.com", httpDefaultPort.getTargetHost());
        assertEquals(80, httpDefaultPort.getTargetPort());

        ProxyConfig ipv6 = ProxyConfig.parse(new String[]{"-t", "http://[::1]:9001/"});
        assertEquals("::1", ipv6.getTargetHost());
        assertEquals(9001, ipv6.getTargetPort());
        assertEquals("[::1]:9001", ipv6.backendAuthority());

        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-t", "https://127.0.0.1:8443"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-t", "127.0.0.1:8080/api"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-t", "[::1"}));
    }

    @Test
    void rejectsInvalidCombinationsAndUnknownOptions() {
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"--unknown"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-p"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-p", "abc"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"-p", "70000"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{"--storetype", "JCEKS"}));
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{
                "--cert", "a.crt"
        }));

        Path cert = tempDir.resolve("a.crt");
        assertThrows(IllegalArgumentException.class, () -> {
            try {
                java.nio.file.Files.writeString(cert, "dummy");
            } catch (Exception ignored) {
            }
            ProxyConfig.parse(new String[]{"--cert", cert.toString()});
        });
    }

    @Test
    void pemAndExplicitKeystoreAreMutuallyExclusive() throws Exception {
        Path cert = tempDir.resolve("a.crt");
        Path key = tempDir.resolve("a.key");
        java.nio.file.Files.writeString(cert, "dummy");
        java.nio.file.Files.writeString(key, "dummy");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.parse(new String[]{
                "--cert", cert.toString(),
                "--key", key.toString(),
                "--keystore", tempDir.resolve("a.p12").toString()
        }));
    }

    @Test
    void autoGenerateAndPemModes() {
        Path missingKs = tempDir.resolve("missing.p12");
        ProxyConfig auto = ProxyConfig.parse(new String[]{"--keystore", missingKs.toString()});
        assertTrue(auto.isAutoGenerateMode());
        assertFalse(auto.isPemMode());

        ProxyConfig regen = ProxyConfig.parse(new String[]{"--keystore", missingKs.toString(), "--regen-cert"});
        assertTrue(regen.isAutoGenerateMode());
    }

    @Test
    void camouflagePropertiesResolvePathsAndMapBackendTargets() throws Exception {
        Path config = tempDir.resolve("nested/proxy.properties");
        Files.createDirectories(config.getParent());
        Files.writeString(config, "camouflage.enabled=true\n"
                + "camouflage.web.root=public-site\n"
                + "camouflage.entry.path=/random-panel-42\n"
                + "camouflage.rewrite.js=true\n");

        ProxyConfig cfg = ProxyConfig.load(config);
        assertTrue(cfg.isCamouflageEnabled());
        assertTrue(cfg.isCamouflageRewriteJs());
        assertEquals(config.getParent().resolve("public-site"), cfg.getCamouflageWebRoot());
        assertEquals("/random-panel-42", cfg.getCamouflageEntryPath());
        assertTrue(cfg.isCamouflageEntry("/random-panel-42"));
        assertTrue(cfg.isCamouflageEntry("/random-panel-42/api?x=1"));
        assertFalse(cfg.isCamouflageEntry("/random-panel-42-other/api"));
        assertEquals("/", cfg.mapCamouflageTarget("/random-panel-42"));
        assertEquals("/?x=1", cfg.mapCamouflageTarget("/random-panel-42?x=1"));
        assertEquals("/api/users?x=1", cfg.mapCamouflageTarget("/random-panel-42/api/users?x=1"));
    }

    @Test
    void camouflageHostAllowlistNormalizesDomainsAndIpAddresses() throws Exception {
        Path config = tempDir.resolve("host-allowlist.properties");
        Files.writeString(config, "camouflage.entry.hosts=Panel.Example.com, 127.0.0.1, [::1]\n");
        ProxyConfig cfg = ProxyConfig.load(config);

        assertEquals(3, cfg.getCamouflageEntryHosts().size());
        assertTrue(cfg.getCamouflageEntryHosts().contains("panel.example.com"));
        assertTrue(cfg.getCamouflageEntryHosts().contains("127.0.0.1"));
        assertTrue(cfg.isCamouflageHostAllowed("PANEL.EXAMPLE.COM."));
        assertTrue(cfg.isCamouflageHostAllowed("panel.example.com:8443"));
        assertTrue(cfg.isCamouflageHostAllowed("127.0.0.1:8443"));
        assertTrue(cfg.isCamouflageHostAllowed("[::1]:8443"));
        assertTrue(cfg.isCamouflageHostAllowed("[0:0:0:0:0:0:0:1]"));
        assertFalse(cfg.isCamouflageHostAllowed("panel.example.com.evil.test"));
        assertFalse(cfg.isCamouflageHostAllowed("127.0.0.2"));
        assertFalse(cfg.isCamouflageHostAllowed("panel.example.com:not-a-port"));
        assertFalse(cfg.isCamouflageHostAllowed(null));
        assertTrue(ProxyConfig.helpText().contains("camouflage.entry.hosts"));
    }

    @Test
    void rejectsInvalidCamouflageHostAllowlistEntries() throws Exception {
        Path config = tempDir.resolve("invalid-host-allowlist.properties");
        String[] invalidHosts = {"https://panel.example.com", "panel.example.com:8443", "*.example.com",
                "999.1.1.1", "[::1]:8443"};
        for (String invalidHost : invalidHosts) {
            Files.writeString(config, "camouflage.entry.hosts=" + invalidHost + "\n");
            assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config), invalidHost);
        }
    }

    @Test
    void rejectsInvalidCamouflageEntriesAndBlankWebRoot() throws Exception {
        Path config = tempDir.resolve("proxy.properties");
        String[] invalidEntries = {"/", "relative", "/bad/", "/bad//path", "/bad/../path", "/bad/%2e%2e", "/bad?x=1", "/bad\\\\path"};
        for (String entry : invalidEntries) {
            Files.writeString(config, "camouflage.enabled=true\ncamouflage.entry.path=" + entry + "\n");
            assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config), entry);
        }

        Files.writeString(config, "camouflage.enabled=true\ncamouflage.web.root= \n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));
        Files.writeString(config, "camouflage.enabled=false\ncamouflage.rewrite.js=true\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));
        assertTrue(ProxyConfig.helpText().contains("camouflage.rewrite.js"));
    }

    @Test
    void authenticationModeRequiresValidTokenAndCompatibleSettings() throws Exception {
        Path config = tempDir.resolve("auth.properties");
        Files.writeString(config, "camouflage.enabled=true\ncamouflage.mode=auth\ncamouflage.auth.token=short\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));

        Files.writeString(config, "camouflage.enabled=true\ncamouflage.mode=auth\n"
                + "camouflage.auth.token=shared-token-123456\ncamouflage.auth.session.hours=0\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));

        Files.writeString(config, "camouflage.enabled=true\ncamouflage.mode=invalid\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));

        Files.writeString(config, "camouflage.enabled=false\ncamouflage.mode=auth\n"
                + "camouflage.auth.token=shared-token-123456\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));

        Files.writeString(config, "camouflage.enabled=true\ncamouflage.mode=auth\ncamouflage.rewrite.js=true\n"
                + "camouflage.auth.token=shared-token-123456\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));

        Files.writeString(config, "camouflage.enabled=true\ncamouflage.mode=auth\n"
                + "camouflage.auth.token=12345678\ncamouflage.auth.session.hours=24\n");
        ProxyConfig cfg = ProxyConfig.load(config);
        assertTrue(cfg.isCamouflageAuthMode());
        assertEquals("12345678", cfg.getCamouflageAuthToken());
        assertEquals(ProxyConfig.CamouflageMode.AUTH, cfg.getCamouflageMode());
        assertEquals(24, cfg.getCamouflageAuthSessionHours());
        assertEquals("/api?x=1", cfg.mapCamouflageTarget("/api?x=1"));
        assertTrue(ProxyConfig.helpText().contains("camouflage.mode=entry"));
    }

    @Test
    void staticUpstreamConfigurationDefaultsToLocalAndValidatesProxyTarget() throws Exception {
        Path config = tempDir.resolve("static-upstream.properties");
        Files.writeString(config, "");
        ProxyConfig local = ProxyConfig.load(config);
        assertEquals("local", local.getCamouflageStaticMode());
        assertFalse(local.isStaticProxyMode());
        assertEquals("127.0.0.1", local.getCamouflageStaticTargetHost());
        assertEquals(8081, local.getCamouflageStaticTargetPort());

        Files.writeString(config, "camouflage.static.mode=PROXY\n"
                + "camouflage.static.target.host=static.example\ncamouflage.static.target.port=18081\n");
        ProxyConfig proxy = ProxyConfig.load(config);
        assertTrue(proxy.isStaticProxyMode());
        assertEquals("static.example", proxy.getCamouflageStaticTargetHost());
        assertEquals(18081, proxy.getCamouflageStaticTargetPort());

        Files.writeString(config, "camouflage.static.mode=redirect\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));
        Files.writeString(config, "camouflage.static.mode=proxy\ncamouflage.static.target.host= \n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));
        Files.writeString(config, "camouflage.static.mode=proxy\ncamouflage.static.target.port=0\n");
        assertThrows(IllegalArgumentException.class, () -> ProxyConfig.load(config));
    }

    @Test
    void helpFlagSkipsValidation() {
        ProxyConfig cfg = ProxyConfig.parse(new String[]{"--help", "-t", "https://bad"});
        assertTrue(cfg.isHelp());
        cfg = ProxyConfig.parse(new String[]{"--unknown-flag", "-h"});
        assertTrue(cfg.isHelp());
        assertTrue(ProxyConfig.helpText().contains("自签名证书"));
    }
}
