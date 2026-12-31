package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpChunkedInput;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.stream.ChunkedFile;
import io.netty.util.ReferenceCountUtil;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.http.HttpPolicy;

final class WebCamouflageHandler extends ChannelInboundHandlerAdapter {
   private static final int MAX_LOGIN_BODY_BYTES = 4096;
   private static final Map<String, String> MIME_TYPES = Map.ofEntries(
         Map.entry(".html", "text/html"), Map.entry(".htm", "text/html"), Map.entry(".shtml", "text/html"),
         Map.entry(".css", "text/css"), Map.entry(".js", "application/javascript"),
         Map.entry(".mjs", "application/javascript"), Map.entry(".json", "application/json"),
         Map.entry(".txt", "text/plain"), Map.entry(".svg", "image/svg+xml"), Map.entry(".svgz", "image/svg+xml"),
         Map.entry(".png", "image/png"), Map.entry(".jpg", "image/jpeg"), Map.entry(".jpeg", "image/jpeg"),
         Map.entry(".gif", "image/gif"), Map.entry(".webp", "image/webp"), Map.entry(".ico", "image/x-icon"),
         Map.entry(".wasm", "application/wasm"), Map.entry(".woff", "font/woff"), Map.entry(".woff2", "font/woff2"),
         Map.entry(".ttf", "font/ttf"), Map.entry(".otf", "font/otf"), Map.entry(".pdf", "application/pdf")
   );
   private static final String[] INDEX_FILES = {"index.html", "index.htm"};

   private final ProxyConfig config;
   private final AccessSessionManager sessions;
   private final StaticSiteService staticSite;
   private final FrontendExchangeHandler staticExchange;
   private boolean discardContent;
   private boolean staticProxyContent;
   private HttpRequest loginRequest;
   private ByteArrayOutputStream loginBody;
   private HttpResponseStatus loginFailure;

   WebCamouflageHandler(ProxyConfig config, AccessSessionManager sessions, StaticSiteService staticSite,
         BackendConnectionPool staticPool, java.util.function.BooleanSupplier draining) {
      this.config = config;
      this.sessions = sessions;
      this.staticSite = staticSite;
      this.staticExchange = staticPool == null ? null
            : new FrontendExchangeHandler(config, staticPool, draining, ProxyRoute.staticUpstream(config));
   }

   @Override
   public void channelRead(ChannelHandlerContext ctx, Object msg) {
      if (msg instanceof HttpRequest request) {
         if (Boolean.TRUE.equals(ctx.channel().attr(FrontendChannelInitializer.BUSY).get())) {
            ReferenceCountUtil.release(msg);
            ctx.close();
            return;
         }
         this.staticProxyContent = false;
         boolean hostAllowed = this.isHostAllowed(request);
         boolean entryRequest = this.config.isCamouflageEntry(request.uri());
         boolean allowedEntryRequest = hostAllowed && entryRequest;
         boolean authenticated = hostAllowed && this.config.isCamouflageAuthMode() && this.sessions != null && this.sessions.isAuthenticated(request);
         boolean logoutRequest = hostAllowed && this.config.isCamouflageAuthMode() && this.isLogout(request.uri());
         boolean authenticatedStatus = authenticated && allowedEntryRequest && !logoutRequest
               && (HttpMethod.GET.equals(request.method()) || HttpMethod.HEAD.equals(request.method()));
         if ((authenticated || !this.config.isCamouflageAuthMode() && allowedEntryRequest) && !logoutRequest && !authenticatedStatus) {
            this.discardContent = false;
            ctx.fireChannelRead(msg);
            return;
         }

         if (authenticatedStatus) {
            this.discardContent = !(msg instanceof LastHttpContent);
            try {
               this.sendAuthenticatedPage(ctx, request);
            } finally {
               ReferenceCountUtil.release(msg);
               if (msg instanceof LastHttpContent) {
                  this.resetHeaderValidation(ctx);
               }
            }
            return;
         }

         if (this.config.isCamouflageAuthMode() && allowedEntryRequest && !logoutRequest && HttpMethod.POST.equals(request.method())) {
            this.startLogin(request);
            if (msg instanceof HttpContent content) {
               this.consumeLoginContent(ctx, content);
            } else {
               ReferenceCountUtil.release(msg);
            }
            return;
         }

         if (this.staticExchange != null && !(this.config.isCamouflageAuthMode() && entryRequest)) {
            this.discardContent = false;
            this.staticProxyContent = !(msg instanceof LastHttpContent);
            this.staticExchange.channelRead(ctx, msg);
            return;
         }

         this.discardContent = !(msg instanceof LastHttpContent);
         try {
            if (this.config.isCamouflageAuthMode() && allowedEntryRequest && HttpMethod.GET.equals(request.method())) {
               this.sendLoginPage(ctx, request, HttpResponseStatus.OK, null);
            } else if (logoutRequest) {
               this.handleLogout(ctx, request);
            } else {
               this.handleStaticRequest(ctx, request);
            }
         } catch (IOException e) {
            this.sendStaticNotFound(ctx, request);
         } finally {
            ReferenceCountUtil.release(msg);
            if (msg instanceof LastHttpContent) {
               this.resetHeaderValidation(ctx);
            }
         }
         return;
      }

      if (msg instanceof HttpContent && this.staticProxyContent) {
         if (msg instanceof LastHttpContent) {
            this.staticProxyContent = false;
         }
         this.staticExchange.channelRead(ctx, msg);
         return;
      }

      if (msg instanceof HttpContent content && this.loginRequest != null) {
         this.consumeLoginContent(ctx, content);
         return;
      }

      if (msg instanceof HttpContent && this.discardContent) {
         if (msg instanceof LastHttpContent) {
            this.discardContent = false;
         }
         ReferenceCountUtil.release(msg);
         if (msg instanceof LastHttpContent) {
            this.resetHeaderValidation(ctx);
         }
         return;
      }

      ctx.fireChannelRead(msg);
   }

   @Override
   public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
      if (this.staticExchange != null && this.staticExchange.hasActiveExchange()) {
         this.staticExchange.exceptionCaught(ctx, cause);
      } else {
         super.exceptionCaught(ctx, cause);
      }
   }

   @Override
   public void channelWritabilityChanged(ChannelHandlerContext ctx) throws Exception {
      if (this.staticExchange != null && this.staticExchange.hasActiveExchange()) {
         this.staticExchange.channelWritabilityChanged(ctx);
      } else {
         super.channelWritabilityChanged(ctx);
      }
   }

   private void startLogin(HttpRequest request) {
      this.loginRequest = request;
      this.loginBody = new ByteArrayOutputStream();
      this.loginFailure = null;
      if (!request.decoderResult().isSuccess()) {
         this.loginFailure = HttpResponseStatus.BAD_REQUEST;
         return;
      }
      String contentType = request.headers().get(HttpHeaderNames.CONTENT_TYPE);
      if (contentType == null) {
         this.loginFailure = HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE;
         return;
      }
      String[] parts = contentType.split(";");
      if (!parts[0].trim().equalsIgnoreCase("application/x-www-form-urlencoded")) {
         this.loginFailure = HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE;
         return;
      }
      for (int i = 1; i < parts.length; i++) {
         String parameter = parts[i].trim();
         if (parameter.toLowerCase(Locale.ROOT).startsWith("charset=")
               && !parameter.substring(parameter.indexOf('=') + 1).trim().equalsIgnoreCase("UTF-8")) {
            this.loginFailure = HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE;
            return;
         }
      }
      try {
         if (HttpUtil.getContentLength(request, -1L) > MAX_LOGIN_BODY_BYTES) {
            this.loginFailure = HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE;
         }
      } catch (NumberFormatException e) {
         this.loginFailure = HttpResponseStatus.BAD_REQUEST;
      }
   }

   private void consumeLoginContent(ChannelHandlerContext ctx, HttpContent content) {
      boolean last = content instanceof LastHttpContent;
      try {
         int length = content.content().readableBytes();
         if (this.loginFailure == null) {
            if (this.loginBody.size() + length > MAX_LOGIN_BODY_BYTES) {
               this.loginFailure = HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE;
               this.loginBody.reset();
            } else {
               this.loginBody.writeBytes(io.netty.buffer.ByteBufUtil.getBytes(content.content(),
                     content.content().readerIndex(), length));
            }
         }
      } finally {
         ReferenceCountUtil.release(content);
      }

      if (last) {
         try {
            this.finishLogin(ctx);
         } finally {
            this.loginRequest = null;
            this.loginBody = null;
            this.loginFailure = null;
            this.resetHeaderValidation(ctx);
         }
      }
   }

   private void finishLogin(ChannelHandlerContext ctx) {
      HttpRequest request = this.loginRequest;
      if (request == null) {
         return;
      }
      if (this.loginFailure != null) {
         this.sendLoginPage(ctx, request, this.loginFailure, "登录请求无效，请重试");
         return;
      }

      final String token;
      try {
         token = this.parseToken(this.loginBody.toByteArray());
      } catch (IllegalArgumentException e) {
         this.sendLoginPage(ctx, request, HttpResponseStatus.BAD_REQUEST, "登录请求无效，请重试");
         return;
      }

      AccessSessionManager.LoginResult result = this.sessions.authenticate(clientIp(ctx.channel()), token);
      if (result == AccessSessionManager.LoginResult.RATE_LIMITED) {
         this.sendLoginPage(ctx, request, HttpResponseStatus.TOO_MANY_REQUESTS, "尝试过于频繁，请稍后重试");
      } else if (result == AccessSessionManager.LoginResult.INVALID_TOKEN) {
         this.sendLoginPage(ctx, request, HttpResponseStatus.UNAUTHORIZED, "访问令牌无效");
      } else {
         AccessSessionManager.SessionGrant grant = this.sessions.createSession();
         this.sendRedirect(ctx, request, "/", grant.cookie());
      }
   }

   private String parseToken(byte[] bytes) {
      String form = decodeUtf8(bytes);
      String token = null;
      for (String field : form.split("&")) {
         if (field.isEmpty()) {
            continue;
         }
         int equals = field.indexOf('=');
         String name = decodeFormComponent(equals >= 0 ? field.substring(0, equals) : field);
         String value = decodeFormComponent(equals >= 0 ? field.substring(equals + 1) : "");
         if (name.equals("token")) {
            if (token != null) {
               throw new IllegalArgumentException("Duplicate token");
            }
            token = value;
         }
      }
      return token == null ? "" : token;
   }

   private void handleLogout(ChannelHandlerContext ctx, HttpRequest request) {
      if (!HttpMethod.POST.equals(request.method())) {
         this.sendStaticNotFound(ctx, request);
         return;
      }
      this.sessions.revoke(request);
      this.sendRedirect(ctx, request, this.config.getCamouflageEntryPath(), this.sessions.clearCookie());
   }

   private boolean isHostAllowed(HttpRequest request) {
      if (this.config.getCamouflageEntryHosts().isEmpty()) {
         return true;
      }
      List<String> hosts = request.headers().getAll(HttpHeaderNames.HOST);
      return hosts.size() == 1 && this.config.isCamouflageHostAllowed(hosts.get(0));
   }

   private boolean isLogout(String target) {
      return this.rawPath(target).equals(this.config.getCamouflageEntryPath() + "/logout");
   }

   private String rawPath(String target) {
      try {
         String path = URI.create(target).getRawPath();
         return path == null ? "" : path;
      } catch (IllegalArgumentException e) {
         return "";
      }
   }

   private void sendLoginPage(ChannelHandlerContext ctx, HttpRequest request, HttpResponseStatus status, String error) {
      String errorHtml = error == null ? "" : "<p class=\"error\">" + error + "</p>";
      String action = htmlEscape(this.config.getCamouflageEntryPath());
      String html = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>身份验证</title>"
            + "<style>body{font-family:sans-serif;background:#f3f4f6;display:grid;place-items:center;min-height:100vh}"
            + "form{background:white;padding:2rem;border-radius:12px;box-shadow:0 8px 30px #0002;min-width:280px}"
            + "input,button{box-sizing:border-box;width:100%;padding:.75rem;margin-top:1rem}button{cursor:pointer}"
            + ".error{color:#b91c1c}</style></head><body><form method=\"post\" action=\"" + action + "\">"
            + "<h1>身份验证</h1><p>请输入访问令牌</p>" + errorHtml
            + "<label for=\"token\">访问令牌</label><input id=\"token\" name=\"token\" type=\"password\" "
            + "required autofocus autocomplete=\"current-password\"><button type=\"submit\">进入</button>"
            + "</form></body></html>";
      byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
      FullHttpResponse response = this.fullResponse(request, status, bytes, "text/html; charset=utf-8");
      response.headers().set(HttpHeaderNames.CACHE_CONTROL, "no-store");
      response.headers().set("X-Frame-Options", "DENY");
      response.headers().set(HttpHeaderNames.CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
      this.writeFullResponse(ctx, request, response);
   }

   private void sendAuthenticatedPage(ChannelHandlerContext ctx, HttpRequest request) {
      String logoutAction = htmlEscape(this.config.getCamouflageEntryPath() + "/logout");
      String html = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>认证状态</title>"
            + "<style>body{font-family:sans-serif;background:#f3f4f6;display:grid;place-items:center;min-height:100vh}"
            + "main{background:white;padding:2rem;border-radius:12px;box-shadow:0 8px 30px #0002;min-width:280px}"
            + "button{padding:.75rem 1rem;cursor:pointer}a{display:block;margin-bottom:1.5rem}</style></head>"
            + "<body><main><h1>认证成功</h1><p>当前浏览器的认证会话仍然有效。</p>"
            + "<a href=\"/\">继续访问后端</a><form method=\"post\" action=\"" + logoutAction + "\">"
            + "<button type=\"submit\">退出认证</button></form></main></body></html>";
      FullHttpResponse response = this.fullResponse(request, HttpResponseStatus.OK,
            html.getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8");
      response.headers().set(HttpHeaderNames.CACHE_CONTROL, "no-store");
      response.headers().set("X-Frame-Options", "DENY");
      response.headers().set(HttpHeaderNames.CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
      this.writeFullResponse(ctx, request, response);
   }

   private static String htmlEscape(String value) {
      return value.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;");
   }

   private void resetHeaderValidation(ChannelHandlerContext ctx) {
      StrictHeaderValidationHandler validation = (StrictHeaderValidationHandler)ctx.channel().pipeline().get("headerValidation");
      if (validation != null) {
         validation.reset();
      }
   }

   private enum ResolveKind { FILE, NOT_FOUND, FORBIDDEN, REDIRECT }

   private record Resolution(ResolveKind kind, Path file, String redirectTarget) {
      static Resolution file(Path file) {
         return new Resolution(ResolveKind.FILE, file, null);
      }

      static Resolution notFound() {
         return new Resolution(ResolveKind.NOT_FOUND, null, null);
      }

      static Resolution forbidden() {
         return new Resolution(ResolveKind.FORBIDDEN, null, null);
      }

      static Resolution redirect(String target) {
         return new Resolution(ResolveKind.REDIRECT, null, target);
      }
   }

   private static final class BadPathException extends Exception {
   }

   private static final class RangeParse {
      boolean ignore;
      boolean unsatisfiable;
      long[][] ranges;
   }

   private void handleStaticRequest(ChannelHandlerContext ctx, HttpRequest request) throws IOException {
      if (!request.decoderResult().isSuccess()) {
         this.sendStaticError(ctx, request, 400, true);
         return;
      }
      String target = request.uri();
      if (target == null || target.isEmpty()) {
         this.sendStaticError(ctx, request, 400, true);
         return;
      }
      if ("*".equals(target)) {
         this.sendStaticError(ctx, request, 400, true);
         return;
      }
      HttpVersion version = request.protocolVersion();
      boolean http11 = HttpVersion.HTTP_1_1.equals(version);
      boolean http10 = HttpVersion.HTTP_1_0.equals(version);
      if (!http11 && !http10) {
         this.sendStaticError(ctx, request, 505, true);
         return;
      }
      if (http11) {
         List<String> hosts = request.headers().getAll(HttpHeaderNames.HOST);
         if (hosts.size() != 1 || hosts.get(0).trim().isEmpty()) {
            this.sendStaticError(ctx, request, 400, true);
            return;
         }
      }
      boolean headOnly = HttpMethod.HEAD.equals(request.method());
      if (!HttpMethod.GET.equals(request.method()) && !headOnly) {
         this.sendStaticError(ctx, request, 405, false);
         return;
      }
      Resolution resolution;
      try {
         resolution = this.resolveStaticPath(target);
      } catch (BadPathException e) {
         this.sendStaticError(ctx, request, 400, false);
         return;
      }
      switch (resolution.kind()) {
         case REDIRECT -> this.sendDirectoryRedirect(ctx, request, resolution.redirectTarget());
         case FORBIDDEN -> this.sendStaticError(ctx, request, 403, false);
         case NOT_FOUND -> this.sendStaticError(ctx, request, 404, false);
         case FILE -> this.sendStaticFile(ctx, request, resolution.file(), headOnly);
      }
   }

   private Resolution resolveStaticPath(String target) throws BadPathException, IOException {
      String rest = target;
      String lower = rest.toLowerCase(Locale.ROOT);
      int schemeEnd = lower.startsWith("http://") ? 7 : (lower.startsWith("https://") ? 8 : -1);
      if (schemeEnd > 0) {
         int slash = rest.indexOf('/', schemeEnd);
         int question = rest.indexOf('?', schemeEnd);
         if (question >= 0 && (slash < 0 || question < slash)) {
            rest = "/" + rest.substring(question);
         } else if (slash >= 0) {
            rest = rest.substring(slash);
         } else {
            rest = "/";
         }
      }
      int hash = rest.indexOf('#');
      if (hash >= 0) {
         rest = rest.substring(0, hash);
      }
      String query = null;
      int q = rest.indexOf('?');
      if (q >= 0) {
         query = rest.substring(q + 1);
         rest = rest.substring(0, q);
      }
      String rawPath = rest.isEmpty() ? "/" : rest;
      String decoded;
      try {
         decoded = decodePath(rawPath);
      } catch (IllegalArgumentException e) {
         throw new BadPathException();
      }
      if (decoded.indexOf('\\') >= 0) {
         return Resolution.notFound();
      }
      String[] parts = decoded.split("/", -1);
      String lastPart = parts.length > 0 ? parts[parts.length - 1] : "";
      boolean trailingSlash = decoded.endsWith("/") || lastPart.equals(".") || lastPart.equals("..");
      List<String> segments = new ArrayList<>();
      for (String segment : parts) {
         if (segment.isEmpty() || segment.equals(".")) {
            continue;
         }
         if (segment.equals("..")) {
            if (segments.isEmpty()) {
               throw new BadPathException();
            }
            segments.remove(segments.size() - 1);
            continue;
         }
         if (segment.indexOf(':') >= 0) {
            return Resolution.notFound();
         }
         segments.add(segment);
      }
      Path root = this.config.getCamouflageWebRoot().toAbsolutePath().normalize();
      Path realRoot;
      try {
         realRoot = root.toRealPath();
      } catch (IOException e) {
         return Resolution.notFound();
      }
      Path candidate;
      try {
         candidate = root;
         for (String segment : segments) {
            candidate = candidate.resolve(segment);
         }
         candidate = candidate.normalize();
      } catch (InvalidPathException e) {
         return Resolution.notFound();
      }
      if (!candidate.startsWith(root)) {
         throw new BadPathException();
      }
      Path real;
      try {
         real = candidate.toRealPath();
      } catch (IOException e) {
         return Resolution.notFound();
      }
      if (!real.startsWith(realRoot)) {
         throw new BadPathException();
      }
      boolean directory = Files.isDirectory(real);
      if (trailingSlash) {
         if (!directory) {
            return Resolution.notFound();
         }
         for (String index : INDEX_FILES) {
            try {
               Path indexReal = real.resolve(index).toRealPath();
               if (indexReal.startsWith(realRoot) && Files.isRegularFile(indexReal)) {
                  return Resolution.file(indexReal);
               }
            } catch (IOException ignored) {
            }
         }
         return Resolution.forbidden();
      }
      if (directory) {
         StringBuilder location = new StringBuilder();
         for (String segment : segments) {
            location.append('/').append(encodePathSegment(segment));
         }
         location.append('/');
         if (query != null) {
            location.append('?').append(query);
         }
         return Resolution.redirect(location.toString());
      }
      if (!Files.isRegularFile(real)) {
         return Resolution.notFound();
      }
      return Resolution.file(real);
   }

   private void sendDirectoryRedirect(ChannelHandlerContext ctx, HttpRequest request, String pathAndQuery) {
      boolean headOnly = HttpMethod.HEAD.equals(request.method());
      boolean keepAlive = keepAlive(request);
      FullHttpResponse response = this.staticSite.errorPage(301, StaticSiteService.nginxReason(301), headOnly);
      response.headers().set("Location", this.redirectAuthority(ctx, request) + pathAndQuery);
      response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
      ChannelFuture written = ctx.writeAndFlush(response);
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private String redirectAuthority(ChannelHandlerContext ctx, HttpRequest request) {
      String scheme = ctx.pipeline().get("ssl") != null ? "https" : "http";
      int defaultPort = scheme.equals("https") ? 443 : 80;
      String host = request.headers().get(HttpHeaderNames.HOST);
      if (host == null || host.trim().isEmpty()) {
         SocketAddress local = ctx.channel().localAddress();
         if (local instanceof InetSocketAddress address) {
            String addressText = address.getAddress() == null
                  ? "localhost" : ProxyConfig.formatHost(address.getAddress().getHostAddress());
            host = address.getPort() == defaultPort ? addressText : addressText + ":" + address.getPort();
         } else {
            host = "localhost";
         }
      } else {
         host = host.trim();
         if (!hasExplicitPort(host)) {
            SocketAddress local = ctx.channel().localAddress();
            if (local instanceof InetSocketAddress address && address.getPort() != defaultPort) {
               host = host + ":" + address.getPort();
            }
         }
      }
      return scheme + "://" + host;
   }

   private static boolean hasExplicitPort(String host) {
      if (host.startsWith("[")) {
         int close = host.indexOf(']');
         return close >= 0 && close + 1 < host.length() && host.charAt(close + 1) == ':';
      }
      return host.indexOf(':') >= 0;
   }

   private void sendStaticFile(ChannelHandlerContext ctx, HttpRequest request, Path file, boolean headOnly) throws IOException {
      BasicFileAttributes attrs = Files.readAttributes(file, BasicFileAttributes.class);
      long size = attrs.size();
      long mtimeSeconds = Math.floorDiv(attrs.lastModifiedTime().toMillis(), 1000L);
      String etag = "\"" + Long.toHexString(mtimeSeconds) + "-" + Long.toHexString(size) + "\"";
      String lastModified = StaticSiteService.httpDate(mtimeSeconds * 1000L);
      String contentType = this.contentType(file);
      boolean keepAlive = keepAlive(request);

      if (isNotModified(request, etag, mtimeSeconds)) {
         DefaultHttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.NOT_MODIFIED);
         response.headers().set("Server", StaticSiteService.SERVER_TOKEN);
         response.headers().set("Date", StaticSiteService.nowHttpDate());
         response.headers().set("Last-Modified", lastModified);
         response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
         response.headers().set("ETag", etag);
         ctx.write(response);
         ChannelFuture written = ctx.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
         written.addListener(future -> {
            if (!keepAlive || !future.isSuccess()) {
               ctx.close();
            }
         });
         return;
      }

      RangeParse range = parseRange(request.headers().get(HttpHeaderNames.RANGE), size);
      if (range.unsatisfiable) {
         this.sendUnsatisfiableRange(ctx, request, size, headOnly, keepAlive);
         return;
      }
      if (!range.ignore && range.ranges != null && range.ranges.length > 0) {
         this.sendPartialFile(ctx, request, file, contentType, lastModified, etag, size, range.ranges, headOnly, keepAlive);
         return;
      }

      DefaultHttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
      response.headers().set("Server", StaticSiteService.SERVER_TOKEN);
      response.headers().set("Date", StaticSiteService.nowHttpDate());
      response.headers().set("Content-Type", contentType);
      response.headers().set("Content-Length", size);
      response.headers().set("Last-Modified", lastModified);
      response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
      response.headers().set("ETag", etag);
      response.headers().set("Accept-Ranges", "bytes");
      this.writeFileBody(ctx, response, file, 0L, size, headOnly, keepAlive);
   }

   private void sendPartialFile(ChannelHandlerContext ctx, HttpRequest request, Path file, String contentType, String lastModified,
         String etag, long size, long[][] ranges, boolean headOnly, boolean keepAlive) throws IOException {
      if (ranges.length == 1) {
         long start = ranges[0][0];
         long end = ranges[0][1];
         long length = end - start + 1;
         DefaultHttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1,
               new HttpResponseStatus(206, "Partial Content"));
         response.headers().set("Server", StaticSiteService.SERVER_TOKEN);
         response.headers().set("Date", StaticSiteService.nowHttpDate());
         response.headers().set("Content-Type", contentType);
         response.headers().set("Content-Length", length);
         response.headers().set("Last-Modified", lastModified);
         response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
         response.headers().set("ETag", etag);
         response.headers().set("Content-Range", "bytes " + start + "-" + end + "/" + size);
         this.writeFileBody(ctx, response, file, start, length, headOnly, keepAlive);
         return;
      }

      String boundary = "----HTTPSAgentProxy-" + UUID.randomUUID();
      long contentLength = MultipartRangeInput.contentLength(contentType, size, ranges, boundary);
      if (contentLength < 0L) {
         this.sendUnsatisfiableRange(ctx, request, size, headOnly, keepAlive);
         return;
      }

      DefaultHttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1,
            new HttpResponseStatus(206, "Partial Content"));
      response.headers().set("Server", StaticSiteService.SERVER_TOKEN);
      response.headers().set("Date", StaticSiteService.nowHttpDate());
      response.headers().set("Content-Type", "multipart/byteranges; boundary=" + boundary);
      response.headers().set("Content-Length", contentLength);
      response.headers().set("Last-Modified", lastModified);
      response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
      response.headers().set("ETag", etag);
      response.headers().set("Accept-Ranges", "bytes");

      ChannelFuture written;
      if (headOnly) {
         ctx.write(response);
         written = ctx.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
      } else {
         MultipartRangeInput input = new MultipartRangeInput(file, contentType, size, ranges, boundary,
               this.config.getHttpMaxChunkBytes(), contentLength);
         ctx.write(response);
         written = ctx.writeAndFlush(new HttpChunkedInput(input));
         written.addListener(future -> {
            try {
               input.close();
            } catch (IOException ignored) {
            }
         });
      }
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private void sendUnsatisfiableRange(ChannelHandlerContext ctx, HttpRequest request, long size,
         boolean headOnly, boolean keepAlive) {
      FullHttpResponse response = this.staticSite.errorPage(416, StaticSiteService.nginxReason(416), headOnly);
      response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
      response.headers().set("Content-Range", "bytes */" + size);
      ChannelFuture written = ctx.writeAndFlush(response);
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private void writeFileBody(ChannelHandlerContext ctx, DefaultHttpResponse response, Path file, long offset,
         long length, boolean headOnly, boolean keepAlive) throws IOException {
      ChannelFuture written;
      if (headOnly || length == 0L) {
         ctx.write(response);
         written = ctx.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
      } else {
         RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r");
         ChunkedFile chunkedFile;
         try {
            raf.seek(offset);
            chunkedFile = new ChunkedFile(raf, offset, length, this.config.getHttpMaxChunkBytes());
         } catch (IOException e) {
            raf.close();
            throw e;
         }
         ctx.write(response);
         written = ctx.writeAndFlush(new HttpChunkedInput(chunkedFile));
         written.addListener(future -> {
            try {
               chunkedFile.close();
            } catch (IOException ignored) {
            }
         });
      }
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private static boolean keepAlive(HttpRequest request) {
      boolean http11 = HttpVersion.HTTP_1_1.equals(request.protocolVersion());
      Set<String> tokens = HttpPolicy.connectionTokens(request.headers());
      return http11 ? !tokens.contains("close") : tokens.contains("keep-alive");
   }

   private static boolean isNotModified(HttpRequest request, String etag, long mtimeSeconds) {
      List<String> ifNoneMatch = request.headers().getAll(HttpHeaderNames.IF_NONE_MATCH);
      if (!ifNoneMatch.isEmpty()) {
         for (String header : ifNoneMatch) {
            for (String token : header.split(",")) {
               String value = token.trim();
               if (value.equals("*") || value.equals(etag) || value.equals("W/" + etag)) {
                  return true;
               }
            }
         }
         return false;
      }
      String ifModifiedSince = request.headers().get(HttpHeaderNames.IF_MODIFIED_SINCE);
      if (ifModifiedSince != null) {
         try {
            ZonedDateTime since = ZonedDateTime.parse(ifModifiedSince.trim(), DateTimeFormatter.RFC_1123_DATE_TIME);
            return mtimeSeconds <= since.toEpochSecond();
         } catch (DateTimeParseException ignored) {
         }
      }
      return false;
   }

   private static RangeParse parseRange(String header, long size) {
      RangeParse result = new RangeParse();
      if (header == null) {
         result.ignore = true;
         return result;
      }
      String value = header.trim();
      if (!value.regionMatches(true, 0, "bytes=", 0, 6)) {
         result.ignore = true;
         return result;
      }
      String spec = value.substring(6).trim();
      if (spec.isEmpty()) {
         result.ignore = true;
         return result;
      }
      List<long[]> list = new ArrayList<>();
      boolean unsatisfiable = false;
      for (String part : spec.split(",", -1)) {
         String p = part.trim();
         int dash = p.indexOf('-');
         if (dash < 0) {
            result.ignore = true;
            return result;
         }
         String a = p.substring(0, dash).trim();
         String b = p.substring(dash + 1).trim();
         long start;
         long end;
         try {
            if (a.isEmpty()) {
               if (b.isEmpty()) {
                  result.ignore = true;
                  return result;
               }
               long suffix = Long.parseLong(b);
               if (suffix <= 0 || size == 0) {
                  unsatisfiable = true;
                  continue;
               }
               start = Math.max(0, size - suffix);
               end = size - 1;
            } else {
               start = Long.parseLong(a);
               if (start < 0) {
                  result.ignore = true;
                  return result;
               }
               if (b.isEmpty()) {
                  end = size - 1;
               } else {
                  end = Long.parseLong(b);
                  if (end < start) {
                     result.ignore = true;
                     return result;
                  }
               }
               if (size == 0 || start >= size) {
                  unsatisfiable = true;
                  continue;
               }
               if (end >= size) {
                  end = size - 1;
               }
            }
         } catch (NumberFormatException e) {
            result.ignore = true;
            return result;
         }
         list.add(new long[]{start, end});
      }
      if (unsatisfiable) {
         result.unsatisfiable = true;
         return result;
      }
      if (list.isEmpty()) {
         result.ignore = true;
         return result;
      }
      result.ranges = list.toArray(new long[0][]);
      return result;
   }

   private void sendStaticError(ChannelHandlerContext ctx, HttpRequest request, int status, boolean forceClose) {
      boolean headOnly = HttpMethod.HEAD.equals(request.method());
      boolean keepAlive = !forceClose && keepAlive(request);
      FullHttpResponse response = this.staticSite.errorPage(status, StaticSiteService.nginxReason(status), headOnly);
      response.headers().set("Connection", keepAlive ? "keep-alive" : "close");
      ChannelFuture written = ctx.writeAndFlush(response);
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private void sendStaticNotFound(ChannelHandlerContext ctx, HttpRequest request) {
      this.sendStaticError(ctx, request, 404, false);
   }

   private void sendRedirect(ChannelHandlerContext ctx, HttpRequest request, String location, String cookie) {
      FullHttpResponse response = this.fullResponse(request, HttpResponseStatus.SEE_OTHER, new byte[0], "text/plain; charset=utf-8");
      response.headers().set(HttpHeaderNames.LOCATION, location);
      response.headers().set(HttpHeaderNames.SET_COOKIE, cookie);
      response.headers().set(HttpHeaderNames.CACHE_CONTROL, "no-store");
      this.writeFullResponse(ctx, request, response);
   }

   private FullHttpResponse fullResponse(HttpRequest request, HttpResponseStatus status, byte[] bytes, String contentType) {
      boolean headOnly = HttpMethod.HEAD.equals(request.method());
      FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status,
            headOnly ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(bytes));
      response.headers().set("Server", StaticSiteService.SERVER_TOKEN);
      response.headers().set("Date", StaticSiteService.nowHttpDate());
      response.headers().set(HttpHeaderNames.CONTENT_TYPE, contentType);
      response.headers().set(HttpHeaderNames.CONTENT_LENGTH, bytes.length);
      response.headers().set("X-Content-Type-Options", "nosniff");
      return response;
   }

   private void writeFullResponse(ChannelHandlerContext ctx, HttpRequest request, FullHttpResponse response) {
      boolean keepAlive = HttpUtil.isKeepAlive(request);
      HttpUtil.setKeepAlive(response, keepAlive);
      ChannelFuture written = ctx.writeAndFlush(response);
      written.addListener(future -> {
         if (!keepAlive || !future.isSuccess()) {
            ctx.close();
         }
      });
   }

   private String contentType(Path file) {
      String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
      for (Map.Entry<String, String> entry : MIME_TYPES.entrySet()) {
         if (name.endsWith(entry.getKey())) {
            return entry.getValue();
         }
      }
      return "application/octet-stream";
   }

   private static String encodePathSegment(String segment) {
      StringBuilder builder = new StringBuilder();
      for (byte b : segment.getBytes(StandardCharsets.UTF_8)) {
         int value = b & 0xff;
         if ((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9')
               || "-._~!$&'()*+,;=:@".indexOf(value) >= 0) {
            builder.append((char)value);
         } else {
            builder.append('%')
                  .append(Character.toUpperCase(Character.forDigit(value >> 4, 16)))
                  .append(Character.toUpperCase(Character.forDigit(value & 0xf, 16)));
         }
      }
      return builder.toString();
   }

   private static String decodePath(String rawPath) {
      ByteArrayOutputStream bytes = new ByteArrayOutputStream(rawPath.length());
      int index = 0;
      while (index < rawPath.length()) {
         char c = rawPath.charAt(index);
         if (c == '%') {
            if (index + 2 >= rawPath.length()) {
               throw new IllegalArgumentException("Incomplete percent encoding");
            }
            int high = Character.digit(rawPath.charAt(index + 1), 16);
            int low = Character.digit(rawPath.charAt(index + 2), 16);
            if (high < 0 || low < 0) {
               throw new IllegalArgumentException("Invalid percent encoding");
            }
            bytes.write((high << 4) | low);
            index += 3;
         } else {
            int codePoint = rawPath.codePointAt(index);
            bytes.writeBytes(new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8));
            index += Character.charCount(codePoint);
         }
      }
      String decoded = decodeUtf8(bytes.toByteArray());
      for (int i = 0; i < decoded.length(); i++) {
         char c = decoded.charAt(i);
         if (c < 0x20 || c == 0x7f) {
            throw new IllegalArgumentException("Illegal path character");
         }
      }
      return decoded;
   }

   private static String decodeFormComponent(String value) {
      ByteArrayOutputStream bytes = new ByteArrayOutputStream(value.length());
      int index = 0;
      while (index < value.length()) {
         char c = value.charAt(index);
         if (c == '+') {
            bytes.write(' ');
            index++;
         } else if (c == '%') {
            if (index + 2 >= value.length()) {
               throw new IllegalArgumentException("Incomplete percent encoding");
            }
            int high = Character.digit(value.charAt(index + 1), 16);
            int low = Character.digit(value.charAt(index + 2), 16);
            if (high < 0 || low < 0) {
               throw new IllegalArgumentException("Invalid percent encoding");
            }
            bytes.write((high << 4) | low);
            index += 3;
         } else {
            int codePoint = value.codePointAt(index);
            bytes.writeBytes(new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8));
            index += Character.charCount(codePoint);
         }
      }
      return decodeUtf8(bytes.toByteArray());
   }

   private static String decodeUtf8(byte[] bytes) {
      try {
         return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
               .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
      } catch (CharacterCodingException e) {
         throw new IllegalArgumentException("Content is not valid UTF-8", e);
      }
   }

   private static String clientIp(Channel channel) {
      SocketAddress address = channel.remoteAddress();
      if (address instanceof InetSocketAddress inet && inet.getAddress() != null) {
         return inet.getAddress().getHostAddress();
      }
      return "unknown";
   }

   @Override
   public void channelInactive(ChannelHandlerContext ctx) throws Exception {
      if (this.staticExchange != null) {
         this.staticExchange.channelInactive(ctx);
      }
      this.staticProxyContent = false;
      this.loginRequest = null;
      this.loginBody = null;
      this.loginFailure = null;
      super.channelInactive(ctx);
   }
}
