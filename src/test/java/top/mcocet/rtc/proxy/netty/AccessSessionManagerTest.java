package top.mcocet.rtc.proxy.netty;

import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpVersion;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.mcocet.rtc.config.ProxyConfig;

import static org.junit.jupiter.api.Assertions.*;

class AccessSessionManagerTest {
    @TempDir
    Path tempDir;

    private ProxyConfig config;

    @BeforeEach
    void setUp() throws Exception {
        Path file = tempDir.resolve("proxy.properties");
        Files.writeString(file, "camouflage.enabled=true\ncamouflage.mode=auth\n"
                + "camouflage.auth.token=shared-token-123456\ncamouflage.auth.session.hours=12\n");
        config = ProxyConfig.load(file);
    }

    @Test
    void sessionsAreUniqueIndependentAndExpire() throws Exception {
        AccessSessionManager manager = new AccessSessionManager(config);
        AccessSessionManager.SessionGrant first = manager.createSession();
        AccessSessionManager.SessionGrant second = manager.createSession();
        assertNotEquals(first.id(), second.id());
        assertEquals(43, first.id().length());
        assertTrue(first.cookie().contains("Secure"));
        assertTrue(first.cookie().contains("HttpOnly"));
        assertTrue(first.cookie().contains("SameSite=Strict"));
        assertTrue(first.cookie().contains("Path=/"));

        HttpRequest firstRequest = requestWithCookie(first);
        HttpRequest secondRequest = requestWithCookie(second);
        assertTrue(manager.isAuthenticated(firstRequest));
        assertTrue(manager.isAuthenticated(secondRequest));
        manager.revoke(firstRequest);
        assertFalse(manager.isAuthenticated(firstRequest));
        assertTrue(manager.isAuthenticated(secondRequest));

        AccessSessionManager expiring = new AccessSessionManager(config, 50L);
        HttpRequest expiredRequest = requestWithCookie(expiring.createSession());
        Thread.sleep(80L);
        assertFalse(expiring.isAuthenticated(expiredRequest));
        expiring.createSession();
        assertEquals(1, expiring.activeSessionCount());
    }

    @Test
    void failedTokensAreRateLimitedPerIp() {
        AccessSessionManager manager = new AccessSessionManager(config);
        for (int i = 0; i < 5; i++) {
            assertEquals(AccessSessionManager.LoginResult.INVALID_TOKEN,
                    manager.authenticate("192.0.2.10", "wrong-token"));
        }
        assertEquals(AccessSessionManager.LoginResult.RATE_LIMITED,
                manager.authenticate("192.0.2.10", "wrong-token"));
        assertEquals(AccessSessionManager.LoginResult.RATE_LIMITED,
                manager.authenticate("192.0.2.10", "shared-token-123456"));
        assertEquals(AccessSessionManager.LoginResult.SUCCESS,
                manager.authenticate("192.0.2.11", "shared-token-123456"));
    }

    @Test
    void concurrentLoginsNeverShareSessions() throws Exception {
        AccessSessionManager manager = new AccessSessionManager(config);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<AccessSessionManager.SessionGrant>> tasks = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                int visitor = i;
                tasks.add(() -> {
                    assertEquals(AccessSessionManager.LoginResult.SUCCESS,
                            manager.authenticate("198.51.100." + visitor, "shared-token-123456"));
                    return manager.createSession();
                });
            }
            Set<String> ids = new HashSet<>();
            for (Future<AccessSessionManager.SessionGrant> task : pool.invokeAll(tasks)) {
                ids.add(task.get().id());
            }
            assertEquals(100, ids.size());
            assertEquals(100, manager.activeSessionCount());
        } finally {
            pool.shutdownNow();
        }
    }

    private static HttpRequest requestWithCookie(AccessSessionManager.SessionGrant grant) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        request.headers().set(HttpHeaderNames.COOKIE, grant.cookie().split(";", 2)[0]);
        return request;
    }
}
