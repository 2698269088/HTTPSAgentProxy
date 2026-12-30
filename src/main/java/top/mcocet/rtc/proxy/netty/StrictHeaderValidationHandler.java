package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.SslHandshakeCompletionEvent;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.ScheduledFuture;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

final class StrictHeaderValidationHandler extends ChannelInboundHandlerAdapter {
   private final int maxHeaderBytes;
   private final long timeoutMs;
   private final StaticSiteService staticSite;
   private ByteBuf header;
   private ScheduledFuture<?> timeoutTask;
   private int scanOffset;
   private boolean complete;
   private boolean rejected;

   StrictHeaderValidationHandler(int maxHeaderBytes, long timeoutMs) {
      this(maxHeaderBytes, timeoutMs, null);
   }

   StrictHeaderValidationHandler(int maxHeaderBytes, long timeoutMs, StaticSiteService staticSite) {
      this.maxHeaderBytes = maxHeaderBytes;
      this.timeoutMs = timeoutMs;
      this.staticSite = staticSite;
   }

   public void channelRead(ChannelHandlerContext ctx, Object msg) {
      if (this.complete) {
         ctx.fireChannelRead(msg);
      } else if (this.rejected) {
         ReferenceCountUtil.release(msg);
      } else if (!(msg instanceof ByteBuf)) {
         ctx.fireChannelRead(msg);
      } else {
         ByteBuf bytes = (ByteBuf)msg;
         if (this.header == null) {
            this.header = Unpooled.buffer(Math.min(4096, this.maxHeaderBytes), this.maxHeaderBytes + 1);
            this.scheduleTimeout(ctx);
         }

         if (this.header.writerIndex() + bytes.readableBytes() > this.maxHeaderBytes) {
            this.reject(ctx, HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "HTTP 头部总大小超出限制");
            ReferenceCountUtil.release(msg);
         } else {
            this.header.writeBytes(bytes);
            ReferenceCountUtil.release(msg);

            for(int i = this.scanOffset; i < this.header.writerIndex(); ++i) {
               if (this.header.getByte(i) == 10) {
                  if (i + 1 < this.header.writerIndex()) {
                     byte next = this.header.getByte(i + 1);
                     if (next == 32 || next == 9) {
                        this.reject(ctx, HttpResponseStatus.BAD_REQUEST, "不支持已废弃的头部折行 (obs-fold)");
                        return;
                     }
                  }

                  if (i >= 1 && this.header.getByte(i - 1) == 10 || i >= 3 && this.header.getByte(i - 3) == 13 && this.header.getByte(i - 2) == 10 && this.header.getByte(i - 1) == 13) {
                     this.complete = true;
                     this.cancelTimeout();
                     ByteBuf decoded = this.header;
                     this.header = null;
                     ctx.fireChannelRead(decoded);
                     return;
                  }
               }
            }

            this.scanOffset = Math.max(0, this.header.writerIndex() - 3);
            if (this.header.writerIndex() > this.maxHeaderBytes) {
               this.reject(ctx, HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "HTTP 头部总大小超出限制");
            }

         }
      }
   }

   public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
      if (evt instanceof SslHandshakeCompletionEvent) {
         this.scheduleTimeout(ctx);
      }

      super.userEventTriggered(ctx, evt);
   }

   private void scheduleTimeout(ChannelHandlerContext ctx) {
      if (this.timeoutTask == null && !this.complete && !this.rejected) {
         this.timeoutTask = ctx.channel().eventLoop().schedule(() -> this.reject(ctx, HttpResponseStatus.REQUEST_TIMEOUT, "请求头读取超时"), this.timeoutMs, TimeUnit.MILLISECONDS);
      }

   }

   void reset() {
      this.cancelTimeout();
      ReferenceCountUtil.release(this.header);
      this.header = null;
      this.scanOffset = 0;
      this.complete = false;
      this.rejected = false;
   }

   private void cancelTimeout() {
      if (this.timeoutTask != null) {
         this.timeoutTask.cancel(false);
         this.timeoutTask = null;
      }

   }

   private void reject(ChannelHandlerContext ctx, HttpResponseStatus status, String detail) {
      this.cancelTimeout();
      this.rejected = true;
      ReferenceCountUtil.release(this.header);
      this.header = null;
      FullHttpResponse response;
      if (this.staticSite != null) {
         response = this.staticSite.errorPage(status, false);
      } else {
         byte[] body = (status.reasonPhrase() + "\n" + detail + "\n").getBytes(StandardCharsets.UTF_8);
         response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status, Unpooled.wrappedBuffer(body));
         response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
         response.headers().set(HttpHeaderNames.CONTENT_LENGTH, body.length);
      }
      response.headers().set("Connection", HttpHeaderValues.CLOSE);
      ctx.channel().writeAndFlush(response).addListener((future) -> ctx.close());
   }

   public void channelInactive(ChannelHandlerContext ctx) throws Exception {
      this.cancelTimeout();
      ReferenceCountUtil.release(this.header);
      this.header = null;
      super.channelInactive(ctx);
   }

   public void handlerRemoved(ChannelHandlerContext ctx) throws Exception {
      this.cancelTimeout();
      ReferenceCountUtil.release(this.header);
      this.header = null;
      super.handlerRemoved(ctx);
   }
}
