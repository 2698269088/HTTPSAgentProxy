package top.mcocet.rtc.proxy.netty;

import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import top.mcocet.rtc.config.ProxyConfig;

public final class AccessSessionManager {
   static final String COOKIE_NAME = "HTTPS_AGENT_PROXY_SESSION";
   private static final long RATE_WINDOW_MILLIS = 60_000L;
   private static final int MAX_FAILURES_PER_WINDOW = 5;

   enum LoginResult { SUCCESS, INVALID_TOKEN, RATE_LIMITED }

   record SessionGrant(String id, String cookie) {
   }

   private record Session(long expiresAt) {
   }

   private static final class AttemptWindow {
      private long startedAt;
      private int failures;

      private AttemptWindow(long now) {
         this.startedAt = now;
      }
   }

   private final byte[] expectedTokenHash;
   private final long sessionTtlMillis;
   private final SecureRandom random = new SecureRandom();
   private final ConcurrentHashMap<String, Session> sessions = new ConcurrentHashMap<>();
   private final ConcurrentHashMap<String, AttemptWindow> attempts = new ConcurrentHashMap<>();

   public AccessSessionManager(ProxyConfig config) {
      this(config, config.getCamouflageAuthSessionHours() * 3_600_000L);
   }

   AccessSessionManager(ProxyConfig config, long sessionTtlMillis) {
      this.expectedTokenHash = sha256(config.getCamouflageAuthToken());
      this.sessionTtlMillis = sessionTtlMillis;
   }

   LoginResult authenticate(String clientIp, String token) {
      long now = System.currentTimeMillis();
      AttemptWindow window = this.attempts.computeIfAbsent(clientIp, ignored -> new AttemptWindow(now));
      synchronized (window) {
         if (now - window.startedAt >= RATE_WINDOW_MILLIS) {
            window.startedAt = now;
            window.failures = 0;
         }
         if (window.failures >= MAX_FAILURES_PER_WINDOW) {
            return LoginResult.RATE_LIMITED;
         }
         boolean success = MessageDigest.isEqual(this.expectedTokenHash, sha256(token));
         if (success) {
            this.attempts.remove(clientIp, window);
            return LoginResult.SUCCESS;
         }
         window.failures++;
         return LoginResult.INVALID_TOKEN;
      }
   }

   SessionGrant createSession() {
      this.removeExpired();
      byte[] randomId = new byte[32];
      this.random.nextBytes(randomId);
      String id = Base64.getUrlEncoder().withoutPadding().encodeToString(randomId);
      long expiresAt = System.currentTimeMillis() + this.sessionTtlMillis;
      this.sessions.put(id, new Session(expiresAt));
      long maxAge = Math.max(1L, this.sessionTtlMillis / 1000L);
      String cookie = COOKIE_NAME + "=" + id + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" + maxAge;
      return new SessionGrant(id, cookie);
   }

   boolean isAuthenticated(HttpRequest request) {
      String id = this.sessionId(request);
      if (id == null) {
         return false;
      }
      Session session = this.sessions.get(id);
      if (session == null) {
         return false;
      }
      if (session.expiresAt() <= System.currentTimeMillis()) {
         this.sessions.remove(id, session);
         return false;
      }
      return true;
   }

   void revoke(HttpRequest request) {
      String id = this.sessionId(request);
      if (id != null) {
         this.sessions.remove(id);
      }
   }

   String clearCookie() {
      return COOKIE_NAME + "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
   }

   int activeSessionCount() {
      return this.sessions.size();
   }

   public void clear() {
      this.sessions.clear();
      this.attempts.clear();
   }

   private String sessionId(HttpRequest request) {
      for (String header : request.headers().getAll(HttpHeaderNames.COOKIE)) {
         for (String part : header.split(";")) {
            String pair = part.trim();
            int equals = pair.indexOf('=');
            if (equals > 0 && pair.substring(0, equals).trim().equals(COOKIE_NAME)) {
               String value = pair.substring(equals + 1).trim();
               return value.isEmpty() || value.length() > 128 ? null : value;
            }
         }
      }
      return null;
   }

   private void removeExpired() {
      long now = System.currentTimeMillis();
      this.sessions.entrySet().removeIf(entry -> entry.getValue().expiresAt() <= now);
      this.attempts.entrySet().removeIf(entry -> {
         AttemptWindow window = entry.getValue();
         synchronized (window) {
            return now - window.startedAt >= RATE_WINDOW_MILLIS;
         }
      });
   }

   private static byte[] sha256(String value) {
      try {
         return MessageDigest.getInstance("SHA-256").digest((value == null ? "" : value).getBytes(StandardCharsets.UTF_8));
      } catch (NoSuchAlgorithmException e) {
         throw new IllegalStateException(e);
      }
   }
}
