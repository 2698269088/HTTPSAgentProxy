package top.mcocet.rtc.proxy.netty;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.util.ReferenceCountUtil;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import top.mcocet.rtc.config.ProxyConfig;

final class FrontendExchangeHandler extends ChannelInboundHandlerAdapter {
   private final ProxyConfig config;
   private final ProxyRoute route;
   private final BackendConnectionPool pool;
   private final BooleanSupplier draining;
   private ProxyExchange active;

   FrontendExchangeHandler(ProxyConfig config, BackendConnectionPool pool, BooleanSupplier draining) {
      this(config, pool, draining, ProxyRoute.main(config));
   }

   FrontendExchangeHandler(ProxyConfig config, BackendConnectionPool pool, BooleanSupplier draining, ProxyRoute route) {
      this.config = config;
      this.route = route;
      this.pool = pool;
      this.draining = draining;
   }

   public void channelRead(ChannelHandlerContext ctx, Object msg) {
      if (msg instanceof HttpRequest request) {
         if (this.active == null && !this.draining.getAsBoolean()) {
            ctx.channel().attr(FrontendChannelInitializer.BUSY).set(true);
            this.active = new ProxyExchange(ctx.channel(), this.config, this.pool, this.draining, () -> {
               this.active = null;
               ctx.channel().attr(FrontendChannelInitializer.BUSY).set(false);
               if (ctx.channel().isActive() && !this.draining.getAsBoolean()) {
                  ((StrictHeaderValidationHandler)ctx.channel().pipeline().get("headerValidation")).reset();
                  this.updateReadTimeout(ctx, (long)this.config.getClientIdleTimeoutMs());
               }

            }, this.route);
            this.active.start(request);
            if (msg instanceof FullHttpRequest) {
               FullHttpRequest full = (FullHttpRequest)msg;
               LastHttpContent content = new DefaultLastHttpContent(full.content().retain(), full.trailingHeaders());
               this.active.onFrontendMessage(content);
               full.release();
            }

            this.updateReadTimeout(ctx, (long)this.config.getReadTimeoutMs());
         } else {
            ReferenceCountUtil.release(msg);
            ctx.close();
         }
      } else {
         if (msg instanceof HttpContent content) {
            if (this.active != null) {
               this.active.onFrontendMessage(content);
               return;
            }
         }

         ReferenceCountUtil.release(msg);
         if (this.active == null) {
            ctx.close();
         }

      }
   }

   boolean hasActiveExchange() {
      return this.active != null;
   }

   private void updateReadTimeout(ChannelHandlerContext ctx, long timeoutMs) {
      if (ctx.channel().pipeline().get("readTimeout") != null) {
         ctx.channel().pipeline().replace("readTimeout", "readTimeout", new ReadTimeoutHandler(timeoutMs, TimeUnit.MILLISECONDS));
      } else {
         ctx.channel().pipeline().addBefore("codec", "readTimeout", new ReadTimeoutHandler(timeoutMs, TimeUnit.MILLISECONDS));
      }

   }

   public void channelInactive(ChannelHandlerContext ctx) throws Exception {
      ctx.channel().attr(FrontendChannelInitializer.BUSY).set(false);
      if (this.active != null) {
         this.active.onFrontendInactive();
         this.active = null;
      }

      super.channelInactive(ctx);
   }

   public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
      if (this.active != null) {
         this.active.onFrontendFailure(cause);
      } else {
         ctx.close();
      }

   }

   public void channelWritabilityChanged(ChannelHandlerContext ctx) throws Exception {
      if (this.active != null) {
         this.active.onFrontendWritabilityChanged();
      }

      super.channelWritabilityChanged(ctx);
   }
}
