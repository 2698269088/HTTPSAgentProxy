package top.mcocet.rtc.proxy.netty;

import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoop;
import io.netty.channel.group.ChannelGroup;
import io.netty.channel.group.DefaultChannelGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.pool.ChannelHealthChecker;
import io.netty.channel.pool.ChannelPoolHandler;
import io.netty.channel.pool.FixedChannelPool;
import io.netty.channel.pool.FixedChannelPool.AcquireTimeoutAction;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.handler.timeout.WriteTimeoutHandler;
import io.netty.util.AttributeKey;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.GlobalEventExecutor;
import io.netty.util.concurrent.ScheduledFuture;
import java.net.InetSocketAddress;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import top.mcocet.rtc.config.ProxyConfig;

public final class BackendConnectionPool {
   public static final AttributeKey<ProxyExchange> EXCHANGE = AttributeKey.valueOf("proxyExchange");
   public static final AttributeKey<Boolean> TUNNEL = AttributeKey.valueOf("backendUpgradeTunnel");
   private static final AttributeKey<Boolean> IDLE = AttributeKey.valueOf("backendIdle");
   private static final AttributeKey<ScheduledFuture<?>> IDLE_CLOSE = AttributeKey.valueOf("backendIdleClose");
   private final ProxyConfig config;
   private final FixedChannelPool pool;
   private final ChannelGroup channels;
   private final AtomicInteger idleCount;
   private volatile boolean draining;

   public BackendConnectionPool(ProxyConfig config, NioEventLoopGroup workerGroup) {
      this(config, workerGroup, ProxyRoute.main(config));
   }

   public BackendConnectionPool(ProxyConfig config, NioEventLoopGroup workerGroup, ProxyRoute route) {
      this.channels = new DefaultChannelGroup(route.staticUpstream() ? "static-backend-channels" : "backend-channels", GlobalEventExecutor.INSTANCE);
      this.idleCount = new AtomicInteger();
      this.config = config;
      Bootstrap bootstrap = (Bootstrap)((Bootstrap)((Bootstrap)((Bootstrap)((Bootstrap)((Bootstrap)((Bootstrap)((Bootstrap)(new Bootstrap()).group(workerGroup)).channel(NioSocketChannel.class)).remoteAddress(new InetSocketAddress(route.host(), route.port())).option(ChannelOption.CONNECT_TIMEOUT_MILLIS, config.getConnectTimeoutMs())).option(ChannelOption.TCP_NODELAY, true)).option(ChannelOption.SO_KEEPALIVE, true)).option(ChannelOption.AUTO_READ, false)).option(ChannelOption.WRITE_BUFFER_HIGH_WATER_MARK, config.getWriteBufferHighWaterMark())).option(ChannelOption.WRITE_BUFFER_LOW_WATER_MARK, config.getWriteBufferLowWaterMark());
      this.pool = new FixedChannelPool(bootstrap, new PoolHandler(), ChannelHealthChecker.ACTIVE, AcquireTimeoutAction.FAIL, (long)config.getBackendAcquireTimeoutMs(), config.getBackendMaxConnections(), config.getBackendMaxPendingAcquires(), true, true);
   }

   public Future<Channel> acquire() {
      return this.draining ? GlobalEventExecutor.INSTANCE.newFailedFuture(new IllegalStateException("代理正在停机")) : this.pool.acquire();
   }

   public void release(Channel channel, boolean reusable) {
      if (channel != null) {
         channel.attr(EXCHANGE).set(null);
         if (reusable && !this.draining && channel.isActive() && this.idleCount.get() < this.config.getBackendMaxIdle()) {
            this.idleCount.incrementAndGet();
            channel.attr(IDLE).set(true);
            this.pool.release(channel).addListener((future) -> {
               if (!future.isSuccess() && Boolean.TRUE.equals(channel.attr(IDLE).getAndSet(false))) {
                  this.idleCount.decrementAndGet();
                  channel.close();
               }

            });
         } else {
            channel.close();
         }
      }
   }

   public void drain() {
      this.draining = true;
      this.pool.closeAsync();
   }

   public void close() {
      this.draining = true;
      this.channels.close();
      this.pool.closeAsync();
   }

   public int acquiredChannelCount() {
      return this.pool.acquiredChannelCount();
   }

   public int channelCount() {
      return this.channels.size();
   }

   private final class PoolHandler implements ChannelPoolHandler {
      public void channelCreated(Channel channel) {
         BackendConnectionPool.this.channels.add(channel);
         channel.attr(BackendConnectionPool.IDLE).set(false);
         HttpClientCodec codec = new HttpClientCodec(BackendConnectionPool.this.config.getMaxHeaderBytes(), BackendConnectionPool.this.config.getMaxHeaderBytes(), 16384, true, true);
         codec.setSingleDecode(false);
         channel.pipeline().addLast("writeTimeout", new WriteTimeoutHandler((long)BackendConnectionPool.this.config.getWriteTimeoutMs(), TimeUnit.MILLISECONDS));
         channel.pipeline().addLast("codec", codec);
         channel.pipeline().addLast("exchange", new BackendHandler());
         channel.closeFuture().addListener((ignored) -> {
            if (Boolean.TRUE.equals(channel.attr(BackendConnectionPool.IDLE).get())) {
               BackendConnectionPool.this.idleCount.decrementAndGet();
            }

         });
      }

      public void channelAcquired(Channel channel) {
         if (Boolean.TRUE.equals(channel.attr(BackendConnectionPool.IDLE).getAndSet(false))) {
            BackendConnectionPool.this.idleCount.decrementAndGet();
         }

         ScheduledFuture<?> closeTask = channel.attr(BackendConnectionPool.IDLE_CLOSE).getAndSet(null);
         if (closeTask != null) {
            closeTask.cancel(false);
         }

         if (channel.pipeline().get("readTimeout") == null) {
            channel.pipeline().addBefore("codec", "readTimeout", new ReadTimeoutHandler((long)BackendConnectionPool.this.config.getReadTimeoutMs(), TimeUnit.MILLISECONDS));
         }

      }

      public void channelReleased(Channel channel) {
         if (channel.pipeline().get("readTimeout") != null) {
            channel.pipeline().remove("readTimeout");
         }

         EventLoop var10000 = channel.eventLoop();
         Objects.requireNonNull(channel);
         ScheduledFuture<?> closeTask = var10000.schedule((Runnable)channel::close, (long)BackendConnectionPool.this.config.getBackendIdleTimeoutMs(), TimeUnit.MILLISECONDS);
         channel.attr(BackendConnectionPool.IDLE_CLOSE).set(closeTask);
      }
   }

   private static final class BackendHandler extends ChannelInboundHandlerAdapter {
      public void channelRead(ChannelHandlerContext ctx, Object msg) {
         ProxyExchange exchange = (ProxyExchange)ctx.channel().attr(BackendConnectionPool.EXCHANGE).get();
         if (exchange == null) {
            ReferenceCountUtil.release(msg);
            ctx.close();
         } else {
            dispatch(exchange, () -> exchange.onBackendMessage(ctx.channel(), msg));
         }
      }

      public void channelInactive(ChannelHandlerContext ctx) throws Exception {
         ProxyExchange exchange = (ProxyExchange)ctx.channel().attr(BackendConnectionPool.EXCHANGE).get();
         if (exchange != null) {
            Objects.requireNonNull(exchange);
            dispatch(exchange, exchange::onBackendInactive);
         }

         super.channelInactive(ctx);
      }

      public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
         ProxyExchange exchange = (ProxyExchange)ctx.channel().attr(BackendConnectionPool.EXCHANGE).get();
         if (exchange != null) {
            dispatch(exchange, () -> exchange.onBackendFailure(cause));
         } else {
            ctx.close();
         }

      }

      public void channelWritabilityChanged(ChannelHandlerContext ctx) throws Exception {
         ProxyExchange exchange = (ProxyExchange)ctx.channel().attr(BackendConnectionPool.EXCHANGE).get();
         if (exchange != null) {
            Objects.requireNonNull(exchange);
            dispatch(exchange, exchange::onBackendWritabilityChanged);
         }

         super.channelWritabilityChanged(ctx);
      }

      private static void dispatch(ProxyExchange exchange, Runnable action) {
         if (!exchange.frontend().eventLoop().isShuttingDown()) {
            if (exchange.frontend().eventLoop().inEventLoop()) {
               action.run();
            } else {
               exchange.frontend().eventLoop().execute(action);
            }

         }
      }
   }
}
