package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.util.ReferenceCountUtil;

final class UpgradeTunnelHandler extends ChannelInboundHandlerAdapter {
   private final Channel peer;

   UpgradeTunnelHandler(Channel peer) {
      this.peer = peer;
   }

   public void channelRead(ChannelHandlerContext ctx, Object msg) {
      if (msg instanceof ByteBuf && this.peer.isActive()) {
         if (!this.peer.isWritable()) {
            ctx.channel().config().setAutoRead(false);
         }

         this.peer.writeAndFlush(msg).addListener((future) -> {
            if (!future.isSuccess()) {
               ctx.close();
               this.peer.close();
            }

         });
      } else {
         ReferenceCountUtil.release(msg);
      }
   }

   public void channelWritabilityChanged(ChannelHandlerContext ctx) throws Exception {
      if (ctx.channel().isWritable() && !this.peer.config().isAutoRead()) {
         this.peer.config().setAutoRead(true);
         this.peer.read();
      }

      super.channelWritabilityChanged(ctx);
   }

   public void channelInactive(ChannelHandlerContext ctx) throws Exception {
      if (this.peer.isActive()) {
         this.peer.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener((future) -> this.peer.close());
      }

      super.channelInactive(ctx);
   }

   public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
      ctx.close();
      this.peer.close();
   }
}
