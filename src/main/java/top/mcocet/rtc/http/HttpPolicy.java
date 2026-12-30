package top.mcocet.rtc.http;

import io.netty.channel.Channel;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpVersion;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.proxy.netty.ProxyRoute;

public final class HttpPolicy {
   private static final Set<String> HOP_BY_HOP = Set.of("connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade");
   private static final Set<String> X_FORWARDED = Set.of("x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "x-real-ip", "x-forwarded-prefix");
   private static final Set<String> FORBIDDEN_TRAILERS = Set.of("content-length", "transfer-encoding", "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade", "expect", "www-authenticate", "authorization");

   private HttpPolicy() {
   }

   public static PreparedRequest prepareRequest(HttpRequest source, ProxyConfig config, Channel frontend) throws ProtocolException {
      return prepareRequest(source, config, frontend, ProxyRoute.main(config));
   }

   public static PreparedRequest prepareRequest(HttpRequest source, ProxyConfig config, Channel frontend, ProxyRoute route) throws ProtocolException {
      if (!source.decoderResult().isSuccess()) {
         throw new ProtocolException(400, "Bad Request", "HTTP 请求头解析失败");
      } else if (HttpMethod.CONNECT.equals(source.method())) {
         throw new ProtocolException(405, "Method Not Allowed", "本工具为反向代理，不支持 CONNECT 隧道");
      } else {
         boolean http11 = HttpVersion.HTTP_1_1.equals(source.protocolVersion());
         List<String> hosts = source.headers().getAll(HttpHeaderNames.HOST);
         if ((!http11 || hosts.size() == 1) && (http11 || hosts.size() <= 1)) {
            String originalHost = hosts.isEmpty() ? null : ((String)hosts.get(0)).trim();
            if ((!http11 || originalHost != null && !originalHost.isEmpty()) && (originalHost == null || !originalHost.contains(",") && !originalHost.contains("/") && !originalHost.contains("\\") && !originalHost.contains("@"))) {
               List<String> expects = source.headers().getAll(HttpHeaderNames.EXPECT);
               boolean expectContinue = false;
               if (!expects.isEmpty()) {
                  if (!http11 || expects.size() != 1 || !HttpHeaderValues.CONTINUE.toString().equalsIgnoreCase(((String)expects.get(0)).trim())) {
                     throw new ProtocolException(417, "Expectation Failed", "仅支持单个 Expect: 100-continue");
                  }

                  expectContinue = true;
               }

               long contentLength = parseContentLength(source.headers(), true);
               boolean chunked = isChunkedRequest(source.headers(), contentLength >= 0L);
               Set<String> connectionTokens = connectionTokens(source.headers());
               boolean keepAlive = http11 ? !connectionTokens.contains("close") : connectionTokens.contains("keep-alive");
               String upgrade = source.headers().get(HttpHeaderNames.UPGRADE);
               boolean upgradeRequested = !route.staticUpstream() && http11 && connectionTokens.contains("upgrade") && upgrade != null && !upgrade.isBlank();
               String originTarget = toOriginForm(source.uri());
               DefaultHttpRequest out = new DefaultHttpRequest(HttpVersion.HTTP_1_1, source.method(),
                     route.staticUpstream() ? originTarget : config.mapCamouflageTarget(originTarget));
               copyRequestHeaders(source.headers(), out.headers(), connectionTokens, config, frontend, originalHost, route);
               if (chunked) {
                  out.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
               } else if (contentLength >= 0L) {
                  out.headers().set(HttpHeaderNames.CONTENT_LENGTH, contentLength);
               }

               if (upgradeRequested) {
                  out.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.UPGRADE);
                  out.headers().set(HttpHeaderNames.UPGRADE, upgrade);
               } else {
                  out.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.KEEP_ALIVE);
               }

               return new PreparedRequest(out, originalHost, keepAlive, upgradeRequested, HttpMethod.HEAD.equals(source.method()), expectContinue && (contentLength > 0L || chunked), http11, chunked || contentLength > 0L);
            } else {
               throw new ProtocolException(400, "Bad Request", "Host 请求头为空或格式非法");
            }
         } else {
            throw new ProtocolException(400, "Bad Request", "HTTP/1.1 请求必须包含唯一 Host，HTTP/1.0 最多一个 Host");
         }
      }
   }

   public static void validateResponse(HttpResponse response, boolean upgradeRequested) throws ProtocolException {
      if (!response.decoderResult().isSuccess()) {
         throw new ProtocolException(502, "Bad Gateway", "后端返回了无法解析的 HTTP 响应");
      } else {
         int status = response.status().code();
         if (status == 101) {
            Set<String> tokens = connectionTokens(response.headers());
            String upgrade = response.headers().get(HttpHeaderNames.UPGRADE);
            if (!upgradeRequested || upgrade == null || upgrade.isBlank() || !tokens.contains("upgrade")) {
               throw new ProtocolException(502, "Bad Gateway", "后端返回了非预期或头部不完整的 101 响应");
            }
         } else if (status < 100 || status >= 200) {
            List<String> transferEncodings = response.headers().getAll(HttpHeaderNames.TRANSFER_ENCODING);
            long contentLength = parseContentLength(response.headers(), false);
            if (!transferEncodings.isEmpty()) {
               if (contentLength >= 0L) {
                  throw new ProtocolException(502, "Bad Gateway", "后端响应同时包含 Transfer-Encoding 和 Content-Length");
               }

               List<String> tokens = commaTokens(transferEncodings);
               if (tokens.size() != 1 || !((String)tokens.get(0)).equals("chunked")) {
                  throw new ProtocolException(502, "Bad Gateway", "后端使用了不支持的 Transfer-Encoding");
               }
            }

         }
      }
   }

   public static void validateTrailers(HttpHeaders trailers, Set<String> connectionTokens) throws ProtocolException {
      for(String name : trailers.names()) {
         String lower = name.toLowerCase(Locale.ROOT);
         if (FORBIDDEN_TRAILERS.contains(lower) || connectionTokens.contains(lower)) {
            throw new ProtocolException(502, "Bad Gateway", "后端响应包含禁止的 Trailer 字段: " + name);
         }
      }

   }

   public static Set<String> connectionTokens(HttpHeaders headers) {
      return new HashSet(commaTokens(headers.getAll(HttpHeaderNames.CONNECTION)));
   }

   public static boolean isHopByHop(String name, Set<String> connectionTokens) {
      String lower = name.toLowerCase(Locale.ROOT);
      return HOP_BY_HOP.contains(lower) || connectionTokens.contains(lower);
   }

   public static void copyResponseHeaders(HttpHeaders source, HttpHeaders target, Set<String> connectionTokens, ProxyConfig config, String originalHost, Channel frontend) {
      copyResponseHeaders(source, target, connectionTokens, config, originalHost, frontend, ProxyRoute.main(config));
   }

   public static void copyResponseHeaders(HttpHeaders source, HttpHeaders target, Set<String> connectionTokens, ProxyConfig config, String originalHost, Channel frontend, ProxyRoute route) {
      for(Map.Entry<String, String> entry : source) {
         String lower = ((String)entry.getKey()).toLowerCase(Locale.ROOT);
         if (!isHopByHop((String)entry.getKey(), connectionTokens) && !lower.equals("content-length")) {
            String value = (String)entry.getValue();
            if (lower.equals("location") && config.isRewriteLocation()) {
               value = rewriteLocation(value, originalHost, config, frontend, route);
            }

            target.add((String)entry.getKey(), value);
         }
      }

   }

   public static long parseContentLength(HttpHeaders headers, boolean request) throws ProtocolException {
      long result = -1L;

      for(String header : headers.getAll(HttpHeaderNames.CONTENT_LENGTH)) {
         for(String part : header.split(",", -1)) {
            String token = part.trim();
            if (token.isEmpty() || token.length() > 18 || !token.chars().allMatch(Character::isDigit)) {
               throw protocol(request, "Content-Length 格式非法");
            }

            long value;
            try {
               value = Long.parseLong(token);
            } catch (NumberFormatException var14) {
               throw protocol(request, "Content-Length 数值溢出");
            }

            if (result >= 0L && result != value) {
               throw protocol(request, "存在多个不一致的 Content-Length");
            }

            result = value;
         }
      }

      return result;
   }

   private static boolean isChunkedRequest(HttpHeaders headers, boolean hasContentLength) throws ProtocolException {
      List<String> values = headers.getAll(HttpHeaderNames.TRANSFER_ENCODING);
      if (values.isEmpty()) {
         return false;
      } else if (hasContentLength) {
         throw new ProtocolException(400, "Bad Request", "同时包含 Transfer-Encoding 和 Content-Length");
      } else {
         List<String> tokens = commaTokens(values);
         if (tokens.size() == 1 && ((String)tokens.get(0)).equals("chunked")) {
            return true;
         } else if (tokens.size() > 1 && ((String)tokens.get(tokens.size() - 1)).equals("chunked")) {
            throw new ProtocolException(501, "Not Implemented", "不支持扩展请求传输编码");
         } else {
            throw new ProtocolException(400, "Bad Request", "非法的请求 Transfer-Encoding");
         }
      }
   }

   private static void copyRequestHeaders(HttpHeaders source, HttpHeaders target, Set<String> connectionTokens, ProxyConfig config, Channel frontend, String originalHost, ProxyRoute route) {
      String host = !route.staticUpstream() && config.isPreserveHost() && originalHost != null ? originalHost : route.authority();
      target.set(HttpHeaderNames.HOST, host);

      for(Map.Entry<String, String> entry : source) {
         String lower = ((String)entry.getKey()).toLowerCase(Locale.ROOT);
         if (!isHopByHop((String)entry.getKey(), connectionTokens) && !lower.equals("host") && !lower.equals("content-length") && !lower.equals("expect") && !X_FORWARDED.contains(lower)) {
            target.add((String)entry.getKey(), entry.getValue());
         }
      }

      String clientIp = clientIp(frontend);
      target.set("X-Real-IP", clientIp);
      target.set("X-Forwarded-For", clientIp);
      target.set("X-Forwarded-Proto", "https");
      target.set("X-Forwarded-Port", localPort(frontend));
      if (!route.staticUpstream() && config.isCamouflageEnabled() && !config.isCamouflageAuthMode()) {
         target.set("X-Forwarded-Prefix", config.getCamouflageEntryPath());
      }
      if (originalHost != null) {
         target.set("X-Forwarded-Host", originalHost);
      }

   }

   private static String rewriteLocation(String location, String originalHost, ProxyConfig config, Channel frontend, ProxyRoute route) {
      if (location == null || location.isEmpty()) {
         return location;
      }
      String host = ProxyConfig.formatHost(route.host());
      List<String> prefixes = new ArrayList();
      prefixes.add("http://" + host + ":" + route.port());
      if (route.port() == 80) {
         prefixes.add("http://" + host);
      }

      if (route.host().equalsIgnoreCase("localhost") || route.host().equals("127.0.0.1")) {
         prefixes.add("http://localhost:" + route.port());
         prefixes.add("http://127.0.0.1:" + route.port());
         if (route.port() == 80) {
            prefixes.add("http://localhost");
            prefixes.add("http://127.0.0.1");
         }
      }

      String authority = originalHost != null && !originalHost.isEmpty() ? "https://" + originalHost : "https://" + ProxyConfig.formatHost(config.getListenHost()) + ":" + localPort(frontend);
      for(String prefix : prefixes) {
         if (location.regionMatches(true, 0, prefix, 0, prefix.length())) {
            int next = prefix.length();
            if (next == location.length()) {
               return authority + entryLocation("", config, route);
            }

            char boundary = location.charAt(next);
            if (boundary == '/' || boundary == '?' || boundary == '#' || boundary == '\\') {
               return authority + entryLocation(location.substring(next), config, route);
            }
         }
      }

      if (location.startsWith("/") && !location.startsWith("//")) {
         return entryLocation(location, config, route);
      }
      return location;
   }

   private static String entryLocation(String location, ProxyConfig config, ProxyRoute route) {
      if (route.staticUpstream() || !config.isCamouflageEnabled() || config.isCamouflageAuthMode() || config.isCamouflageEntry(location)) {
         return location;
      }
      if (location.isEmpty()) {
         return config.getCamouflageEntryPath();
      }
      if (location.startsWith("/") || location.startsWith("?") || location.startsWith("#")) {
         return config.getCamouflageEntryPath() + location;
      }
      return location;
   }

   private static List<String> commaTokens(List<String> values) {
      List<String> tokens = new ArrayList();

      for(String value : values) {
         for(String part : value.split(",")) {
            String token = part.trim().toLowerCase(Locale.ROOT);
            if (!token.isEmpty()) {
               tokens.add(token);
            }
         }
      }

      return tokens;
   }

   private static ProtocolException protocol(boolean request, String message) {
      return request ? new ProtocolException(400, "Bad Request", message) : new ProtocolException(502, "Bad Gateway", message);
   }

   private static String toOriginForm(String target) {
      String lower = target.toLowerCase(Locale.ROOT);
      int schemeEnd = lower.startsWith("http://") ? 7 : (lower.startsWith("https://") ? 8 : -1);
      if (schemeEnd < 0) {
         return target;
      } else {
         int slash = target.indexOf(47, schemeEnd);
         int question = target.indexOf(63, schemeEnd);
         if (question < 0 || slash >= 0 && question >= slash) {
            return slash >= 0 ? target.substring(slash) : "/";
         } else {
            String var10000 = target.substring(question);
            return "/" + var10000;
         }
      }
   }

   private static String clientIp(Channel channel) {
      SocketAddress var2 = channel.remoteAddress();
      if (var2 instanceof InetSocketAddress address) {
         if (address.getAddress() != null) {
            return address.getAddress().getHostAddress();
         }
      }

      return "unknown";
   }

   private static int localPort(Channel channel) {
      SocketAddress var2 = channel.localAddress();
      int var10000;
      if (var2 instanceof InetSocketAddress address) {
         var10000 = address.getPort();
      } else {
         var10000 = 0;
      }

      return var10000;
   }

   public static record PreparedRequest(HttpRequest request, String originalHost, boolean keepAlive, boolean upgrade, boolean headOnly, boolean expectContinue, boolean clientHttp11, boolean bodyExpected) {
   }

   public static final class ProtocolException extends Exception {
      private final int status;
      private final String reason;

      public ProtocolException(int status, String reason, String message) {
         super(message);
         this.status = status;
         this.reason = reason;
      }

      public int status() {
         return this.status;
      }

      public String reason() {
         return this.reason;
      }
   }
}
