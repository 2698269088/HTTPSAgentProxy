package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpObject;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.timeout.ReadTimeoutException;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.Future;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.http.HttpPolicy;

public final class ProxyExchange {
   private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
   private final Channel frontend;
   private final ProxyConfig config;
   private final ProxyRoute route;
   private final BackendConnectionPool pool;
   private final BooleanSupplier draining;
   private final Runnable completion;
   private final long startedAt = System.currentTimeMillis();
   private final ArrayDeque<HttpContent> requestQueue = new ArrayDeque();
   private final ArrayDeque<Outbound> responseQueue = new ArrayDeque();
   private HttpPolicy.PreparedRequest prepared;
   private JsBackendUrlRewriter responseRewriter;
   private Channel backend;
   private boolean requestHeadSent;
   private boolean requestComplete;
   private boolean requestWriteInProgress;
   private boolean responseWriteInProgress;
   private boolean responseFinal;
   private boolean responseCompleted;
   private boolean responseHeadSent;
   private boolean responseNoBody;
   private boolean backendReusable;
   private boolean keepAliveClient;
   private boolean finished;
   private boolean completed;
   private String method = "-";
   private String target = "-";
   private int interimCount;

   ProxyExchange(Channel frontend, ProxyConfig config, BackendConnectionPool pool, BooleanSupplier draining, Runnable completion) {
      this(frontend, config, pool, draining, completion, ProxyRoute.main(config));
   }

   ProxyExchange(Channel frontend, ProxyConfig config, BackendConnectionPool pool, BooleanSupplier draining, Runnable completion, ProxyRoute route) {
      this.frontend = frontend;
      this.config = config;
      this.route = route;
      this.pool = pool;
      this.draining = draining;
      this.completion = completion;
   }

   Channel frontend() {
      return this.frontend;
   }

   void start(HttpRequest source) {
      this.frontend.config().setAutoRead(false);
      this.method = source.method().name();
      this.target = this.config.isCamouflageEnabled() ? "[secure-entry]" : source.uri();

      try {
         this.prepared = HttpPolicy.prepareRequest(source, this.config, this.frontend, this.route);
      } catch (HttpPolicy.ProtocolException e) {
         this.sendError(e.status(), e.reason(), e.getMessage(), source.method().name().equalsIgnoreCase("HEAD"));
         return;
      }

      this.keepAliveClient = this.prepared.keepAlive() && !this.draining.getAsBoolean();
      this.requestComplete = !this.prepared.bodyExpected();
      this.pool.acquire().addListener((future) -> this.execute(() -> {
            if (future.isSuccess()) {
               Channel acquired = (Channel)future.getNow();
               if (!this.finished && this.frontend.isActive()) {
                  if (this.draining.getAsBoolean()) {
                     this.pool.release(acquired, false);
                     this.sendError(503, "Service Unavailable", "代理正在停机，已取消后端连接租约", this.prepared.headOnly());
                  } else {
                     this.backend = acquired;
                     this.backend.attr(BackendConnectionPool.EXCHANGE).set(this);
                     this.backend.writeAndFlush(this.prepared.request()).addListener((writeFuture) -> this.execute(() -> this.onRequestHeadWritten(writeFuture)));
                  }
               } else {
                  this.pool.release(acquired, false);
               }
            } else {
               int status = !this.draining.getAsBoolean() && !(future.cause() instanceof TimeoutException) ? 502 : 503;
               this.sendError(status, status == 503 ? "Service Unavailable" : "Bad Gateway", "无法取得后端连接: " + future.cause().getMessage(), this.prepared.headOnly());
            }
         }));
   }

   private void onRequestHeadWritten(Future<? super Void> future) {
      if (!future.isSuccess()) {
         this.sendError(502, "Bad Gateway", "向后端写入请求头失败", this.prepared.headOnly());
      } else {
         if (!this.prepared.bodyExpected()) {
            this.backend.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
         }

         this.requestHeadSent = true;
         if (this.prepared.expectContinue() && !this.responseFinal) {
            this.frontend.writeAndFlush(new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.CONTINUE));
            this.frontend.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
         }

         this.pumpRequest();
         this.maybeReadBackend();
      }
   }

   void onFrontendMessage(HttpContent content) {
      if (!this.finished && !this.requestComplete && (!this.responseFinal || this.requestComplete)) {
         if (content instanceof LastHttpContent) {
            LastHttpContent last = (LastHttpContent)content;
            this.requestComplete = true;

            try {
               HttpPolicy.validateTrailers(last.trailingHeaders(), Set.of());
            } catch (HttpPolicy.ProtocolException var4) {
               ReferenceCountUtil.release(content);
               this.sendError(400, "Bad Request", "请求包含禁止的 Trailer 字段", this.prepared.headOnly());
               return;
            }
         }

         this.requestQueue.add(content);
         this.pumpRequest();
      } else {
         ReferenceCountUtil.release(content);
      }
   }

   private void pumpRequest() {
      if (!this.requestWriteInProgress && this.requestHeadSent && this.backend != null && this.backend.isActive() && this.backend.isWritable() && (!this.responseFinal || this.requestComplete)) {
         HttpContent content = (HttpContent)this.requestQueue.poll();
         if (content == null) {
            this.maybeReadFrontend();
         } else {
            this.requestWriteInProgress = true;
            this.backend.writeAndFlush(content).addListener((future) -> this.execute(() -> {
                  this.requestWriteInProgress = false;
                  if (!future.isSuccess()) {
                     this.sendError(502, "Bad Gateway", "请求体转发失败: " + future.cause().getMessage(), this.prepared.headOnly());
                  } else {
                     if (!this.finished) {
                        this.pumpRequest();
                     }

                  }
               }));
         }
      }
   }

   private void execute(Runnable action) {
      if (this.frontend.eventLoop().inEventLoop()) {
         action.run();
      } else {
         this.frontend.eventLoop().execute(action);
      }

   }

   private void maybeReadFrontend() {
      if (!this.finished && !this.requestComplete && !this.responseFinal && this.requestQueue.isEmpty() && !this.requestWriteInProgress && this.backend != null && this.backend.isWritable() && this.frontend.isActive()) {
         this.frontend.read();
      }

   }

   void onBackendMessage(Channel source, Object msg) {
      if (source != this.backend) {
         ReferenceCountUtil.release(msg);
      } else if (this.finished) {
         if (this.prepared.upgrade() && msg instanceof HttpContent) {
            HttpContent content = (HttpContent)msg;
            this.frontend.writeAndFlush(content.content());
         } else if (this.prepared.upgrade() && msg instanceof ByteBuf) {
            this.frontend.writeAndFlush(msg);
         } else {
            ReferenceCountUtil.release(msg);
         }

      } else {
         try {
            if (msg instanceof HttpResponse) {
               HttpResponse response = (HttpResponse)msg;
               this.onBackendResponse(response);
            }

            if (msg instanceof HttpContent) {
               HttpContent content = (HttpContent)msg;
               this.onBackendContent(content);
            }

            if (!(msg instanceof HttpResponse) && !(msg instanceof HttpContent)) {
               ReferenceCountUtil.release(msg);
               throw new HttpPolicy.ProtocolException(502, "Bad Gateway", "后端返回了未知消息类型");
            }
         } catch (HttpPolicy.ProtocolException e) {
            ReferenceCountUtil.release(msg);
            this.sendError(e.status(), e.reason(), e.getMessage(), this.prepared != null && this.prepared.headOnly());
         }

      }
   }

   private void onBackendResponse(HttpResponse response) throws HttpPolicy.ProtocolException {
      HttpPolicy.validateResponse(response, this.prepared.upgrade());
      int status = response.status().code();
      if (status >= 100 && status < 200 && status != 101) {
         if (++this.interimCount > this.config.getMaxInterimResponses()) {
            throw new HttpPolicy.ProtocolException(502, "Bad Gateway", "后端返回了过多 1xx 临时响应");
         } else {
            DefaultHttpResponse out = new DefaultHttpResponse(HttpVersion.HTTP_1_1, response.status());
            HttpPolicy.copyResponseHeaders(response.headers(), out.headers(), HttpPolicy.connectionTokens(response.headers()), this.config, this.prepared.originalHost(), this.frontend);
            out.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
            this.responseQueue.add(new Outbound(out, false, false, true));
            this.pumpResponse();
         }
      } else if (this.responseFinal) {
         throw new HttpPolicy.ProtocolException(502, "Bad Gateway", "后端返回了多个最终响应");
      } else {
         this.responseFinal = true;
         this.responseHeadSent = true;
         if (!this.requestComplete) {
            this.keepAliveClient = false;
            this.releaseRequestQueue();
         }

         if (status == 101) {
            DefaultHttpResponse out = new DefaultHttpResponse(HttpVersion.HTTP_1_1, response.status());

            for(Map.Entry<String, String> entry : response.headers()) {
               if (!((String)entry.getKey()).equalsIgnoreCase("Content-Length")) {
                  out.headers().add((String)entry.getKey(), entry.getValue());
               }
            }

            out.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.UPGRADE);
            this.responseQueue.add(new Outbound(out, false, true, false));
            this.backendReusable = false;
            this.pumpResponse();
         } else {
            this.responseNoBody = this.prepared.headOnly() || status == 204 || status == 304;
            this.responseRewriter = this.route.staticUpstream() ? null : JsBackendUrlRewriter.create(this.config, this.prepared.request(), response,
                  this.prepared.originalHost(), this.frontend, this.prepared.headOnly());
            long contentLength = HttpPolicy.parseContentLength(response.headers(), false);
            boolean chunked = !response.headers().getAll(HttpHeaderNames.TRANSFER_ENCODING).isEmpty();
            this.backendReusable = HttpVersion.HTTP_1_1.equals(response.protocolVersion()) && HttpUtil.isKeepAlive(response) && (this.responseNoBody || chunked || contentLength >= 0L) && this.requestComplete && !this.prepared.headOnly() && !this.draining.getAsBoolean();
            this.keepAliveClient = this.keepAliveClient && !this.draining.getAsBoolean();
            DefaultHttpResponse out = new DefaultHttpResponse(HttpVersion.HTTP_1_1, response.status());
            Set<String> connectionTokens = HttpPolicy.connectionTokens(response.headers());
            HttpPolicy.copyResponseHeaders(response.headers(), out.headers(), connectionTokens, this.config, this.prepared.originalHost(), this.frontend, this.route);
            out.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            out.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
            if (this.responseNoBody) {
               if ((this.prepared.headOnly() || status == 304) && contentLength >= 0L) {
                  out.headers().set(HttpHeaderNames.CONTENT_LENGTH, contentLength);
               }
            } else if (this.responseRewriter != null) {
               for (String header : new String[]{"ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Accept-Ranges"}) {
                  out.headers().remove(header);
               }
               if (this.prepared.clientHttp11()) {
                  out.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
               } else {
                  this.keepAliveClient = false;
               }
            } else if (chunked) {
               if (this.prepared.clientHttp11()) {
                  out.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
               } else {
                  this.keepAliveClient = false;
               }
            } else if (contentLength >= 0L) {
               out.headers().set(HttpHeaderNames.CONTENT_LENGTH, contentLength);
            } else {
               this.backendReusable = false;
               if (this.prepared.clientHttp11()) {
                  out.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
               } else {
                  this.keepAliveClient = false;
               }
            }

            if (!this.requestComplete) {
               this.keepAliveClient = false;
               this.backendReusable = false;
            }

            out.headers().set(HttpHeaderNames.CONNECTION, this.keepAliveClient ? HttpHeaderValues.KEEP_ALIVE : HttpHeaderValues.CLOSE);
            this.responseCompleted = this.responseNoBody;
            this.responseQueue.add(new Outbound(out, this.responseNoBody, false, this.responseNoBody));
            this.pumpResponse();
            this.logAccess(status);
         }
      }
   }

   private void onBackendContent(HttpContent content) throws HttpPolicy.ProtocolException {
      if (this.responseFinal && !this.responseNoBody && !this.responseCompleted) {
         boolean last = content instanceof LastHttpContent;
         if (last) {
            LastHttpContent lastContent = (LastHttpContent)content;
            HttpPolicy.validateTrailers(lastContent.trailingHeaders(), Set.of());
            if (!this.prepared.clientHttp11() && !lastContent.trailingHeaders().isEmpty()) {
               lastContent.trailingHeaders().clear();
            }

            this.responseCompleted = true;
         }

         HttpContent outbound = content;
         if (this.responseRewriter != null) {
            try {
               outbound = this.responseRewriter.rewrite(content);
            } catch (IOException e) {
               throw new HttpPolicy.ProtocolException(502, "Bad Gateway", "后端 JavaScript 内容转换失败: " + e.getMessage());
            }
         }
         if (outbound == null) {
            this.maybeReadBackend();
            return;
         }
         this.responseQueue.add(new Outbound(outbound, last, false, false));
         this.pumpResponse();
      } else {
         ReferenceCountUtil.release(content);
      }
   }

   private void pumpResponse() {
      if (!this.responseWriteInProgress && !this.finished && this.frontend.isWritable()) {
         Outbound outbound = (Outbound)this.responseQueue.poll();
         if (outbound == null) {
            this.maybeReadBackend();
         } else {
            this.responseWriteInProgress = true;
            ChannelFuture write = this.frontend.writeAndFlush(outbound.message());
            if (outbound.emptyBody()) {
               write = this.frontend.writeAndFlush(LastHttpContent.EMPTY_LAST_CONTENT);
            }

            write.addListener((future) -> {
               this.responseWriteInProgress = false;
               if (!future.isSuccess()) {
                  this.closeBoth();
               } else {
                  if (outbound.upgrade()) {
                     this.startUpgradeTunnel();
                  } else if (outbound.finish()) {
                     this.finishNormal();
                  } else {
                     this.pumpResponse();
                  }

               }
            });
         }
      }
   }

   private void maybeReadBackend() {
      if (!this.finished && this.requestHeadSent && this.backend != null && this.backend.isActive() && !this.responseCompleted && this.responseQueue.isEmpty() && !this.responseWriteInProgress && this.frontend.isWritable()) {
         this.backend.read();
      }

   }

   private void startUpgradeTunnel() {
      this.finished = true;
      this.releaseRequestQueue();

      Outbound pending;
      while((pending = (Outbound)this.responseQueue.poll()) != null) {
         HttpObject var3 = pending.message();
         if (var3 instanceof HttpContent content) {
            this.frontend.writeAndFlush(content.content());
         } else {
            ReferenceCountUtil.release(pending.message());
         }
      }

      ChannelHandler serverCodec = this.frontend.pipeline().get("codec");
      HttpClientCodec clientCodec = (HttpClientCodec)this.backend.pipeline().get("codec");
      if (this.frontend.pipeline().get("exchange") != null) {
         this.frontend.pipeline().remove("exchange");
      }

      if (this.backend.pipeline().get("exchange") != null) {
         this.backend.pipeline().remove("exchange");
      }

      this.frontend.pipeline().addLast("tunnel", new UpgradeTunnelHandler(this.backend));
      this.backend.pipeline().addLast("tunnel", new UpgradeTunnelHandler(this.frontend));
      this.backend.attr(BackendConnectionPool.TUNNEL).set(true);
      this.backend.attr(BackendConnectionPool.EXCHANGE).set(null);
      if (serverCodec != null) {
         this.frontend.pipeline().remove(serverCodec);
      }

      if (clientCodec != null) {
         ChannelHandlerContext context = this.backend.pipeline().context(clientCodec);
         if (context != null) {
            clientCodec.prepareUpgradeFrom(context);
            clientCodec.upgradeFrom(context);
         }
      }

      this.frontend.config().setAutoRead(true);
      this.backend.config().setAutoRead(true);
      this.frontend.read();
      this.backend.read();
   }

   private void finishNormal() {
      if (!this.finished) {
         this.finished = true;
         this.closeResponseRewriter();
         boolean reusable = this.backendReusable && this.requestComplete && !this.draining.getAsBoolean();
         if (this.backend != null) {
            this.pool.release(this.backend, reusable);
         }

         this.complete();
         if (this.keepAliveClient && !this.draining.getAsBoolean() && this.frontend.isActive()) {
            this.frontend.config().setAutoRead(true);
            this.frontend.read();
         } else {
            this.frontend.close();
         }

      }
   }

   private void sendError(int status, String reason, String detail, boolean headOnly) {
      if (!this.finished) {
         this.finished = true;
         this.closeResponseRewriter();
         this.releaseRequestQueue();
         this.releaseResponseQueue();
         if (this.backend != null) {
            this.pool.release(this.backend, false);
         }

         if (!this.responseHeadSent && this.frontend.isActive()) {
            FullHttpResponse response;
            if (this.route.staticUpstream()) {
               response = new StaticSiteService(this.config).errorPage(status, StaticSiteService.nginxReason(status), headOnly);
            } else {
               byte[] bytes = ("HTTP " + status + " " + reason + "\n" + (detail == null ? "" : detail) + "\n").getBytes(StandardCharsets.UTF_8);
               ByteBuf body = headOnly ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(bytes);
               response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, new HttpResponseStatus(status, reason), body);
               response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
               response.headers().set(HttpHeaderNames.CONTENT_LENGTH, headOnly ? 0 : bytes.length);
            }
            response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
            response.headers().set("X-Content-Type-Options", "nosniff");
            this.frontend.writeAndFlush(response).addListener((future) -> {
               this.frontend.close();
               this.complete();
            });
            this.logAccess(status);
         } else {
            this.frontend.close();
            this.complete();
         }
      }
   }

   void onFrontendInactive() {
      if (!this.finished) {
         this.finished = true;
         this.closeResponseRewriter();
         this.releaseRequestQueue();
         this.releaseResponseQueue();
         if (this.backend != null) {
            this.pool.release(this.backend, false);
         }

         this.complete();
      }

   }

   void onFrontendFailure(Throwable cause) {
      this.onFrontendInactive();
   }

   void onBackendInactive() {
      if (!this.finished) {
         if (!this.responseCompleted) {
            if (this.responseFinal && !this.responseNoBody && this.responseHeadSent) {
               this.sendError(502, "Bad Gateway", "后端提前关闭了响应", this.prepared.headOnly());
            } else if (!this.responseFinal) {
               this.sendError(502, "Bad Gateway", "后端未返回响应就关闭了连接", this.prepared != null && this.prepared.headOnly());
            } else {
               this.closeBoth();
            }

         }
      }
   }

   void onBackendFailure(Throwable cause) {
      if (!this.finished) {
         if (cause instanceof ReadTimeoutException) {
            this.sendError(504, "Gateway Timeout", "后端响应空闲超时", this.prepared != null && this.prepared.headOnly());
         } else {
            this.sendError(502, "Bad Gateway", "后端连接异常: " + cause.getMessage(), this.prepared != null && this.prepared.headOnly());
         }

      }
   }

   void onBackendWritabilityChanged() {
      if (!this.finished) {
         this.pumpRequest();
         this.maybeReadFrontend();
      }

   }

   void onFrontendWritabilityChanged() {
      if (!this.finished) {
         this.pumpResponse();
      }

   }

   private void closeBoth() {
      if (!this.finished) {
         this.finished = true;
         this.closeResponseRewriter();
         this.releaseRequestQueue();
         this.releaseResponseQueue();
         if (this.backend != null) {
            this.pool.release(this.backend, false);
         }

         this.frontend.close();
         this.complete();
      }
   }

   private void complete() {
      if (!this.completed) {
         this.completed = true;
         this.completion.run();
      }

   }

   private void closeResponseRewriter() {
      if (this.responseRewriter != null) {
         this.responseRewriter.close();
         this.responseRewriter = null;
      }
   }

   private void releaseRequestQueue() {
      HttpContent content;
      while((content = (HttpContent)this.requestQueue.poll()) != null) {
         ReferenceCountUtil.release(content);
      }

   }

   private void releaseResponseQueue() {
      Outbound outbound;
      while((outbound = (Outbound)this.responseQueue.poll()) != null) {
         ReferenceCountUtil.release(outbound.message());
      }

   }

   private void logAccess(int status) {
      String ip = this.frontend.remoteAddress() != null ? this.frontend.remoteAddress().toString() : "unknown";
      PrintStream var10000 = System.out;
      String var10001 = LocalDateTime.now().format(TIME_FMT);
      var10000.println("[" + var10001 + "] " + ip + " \"" + this.method + " " + (this.target.length() <= 200 ? this.target : this.target.substring(0, 200) + "...") + "\" -> " + status + " (" + (System.currentTimeMillis() - this.startedAt) + " ms)");
   }

   private static record Outbound(HttpObject message, boolean finish, boolean upgrade, boolean emptyBody) {
   }
}
