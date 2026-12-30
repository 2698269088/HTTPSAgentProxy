package top.mcocet.rtc.proxy;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelOption;
import io.netty.channel.group.ChannelGroup;
import io.netty.channel.group.DefaultChannelGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.netty.util.concurrent.GlobalEventExecutor;
import io.netty.util.concurrent.ScheduledFuture;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Files;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.proxy.netty.AccessSessionManager;
import top.mcocet.rtc.proxy.netty.BackendConnectionPool;
import top.mcocet.rtc.proxy.netty.FrontendChannelInitializer;
import top.mcocet.rtc.proxy.netty.ProxyRoute;

public class HttpsReverseProxy {
   private final ProxyConfig config;
   private final SSLContext sslContext;
   private final Object lifecycleLock = new Object();
   private final ChannelGroup clients;
   private final CountDownLatch terminated;
   private final AtomicInteger groupTermination;
   private final AtomicBoolean eventLoopShutdown;
   private volatile State state;
   private volatile int activeConnections;
   private NioEventLoopGroup bossGroup;
   private NioEventLoopGroup workerGroup;
   private BackendConnectionPool backendPool;
   private BackendConnectionPool staticBackendPool;
   private AccessSessionManager accessSessions;
   private Channel serverChannel;
   private ScheduledFuture<?> forceStopTask;

   public HttpsReverseProxy(ProxyConfig config, SSLContext sslContext) {
      this.clients = new DefaultChannelGroup("https-clients", GlobalEventExecutor.INSTANCE);
      this.terminated = new CountDownLatch(1);
      this.groupTermination = new AtomicInteger(2);
      this.eventLoopShutdown = new AtomicBoolean();
      this.state = HttpsReverseProxy.State.NEW;
      this.config = config;
      this.sslContext = sslContext;
   }

   public synchronized void start() throws IOException {
      if (this.state != HttpsReverseProxy.State.NEW) {
         throw new IllegalStateException("代理已经启动过，不能重复启动同一实例");
      } else {
         if (this.config.isCamouflageEnabled()) {
            try {
               Files.createDirectories(this.config.getCamouflageWebRoot());
            } catch (IOException e) {
               throw new IOException("无法创建网页伪装目录: " + this.config.getCamouflageWebRoot(), e);
            }
         }
         if (this.config.isCamouflageAuthMode()) {
            this.accessSessions = new AccessSessionManager(this.config);
         }
         this.state = HttpsReverseProxy.State.RUNNING;
         this.bossGroup = new NioEventLoopGroup(this.config.getBossThreads(), new DefaultThreadFactory("proxy-accept", true));
         this.workerGroup = new NioEventLoopGroup(this.config.getWorkerThreads(), new DefaultThreadFactory("proxy-worker", true));
         this.backendPool = new BackendConnectionPool(this.config, this.workerGroup);
         if (this.config.isCamouflageEnabled() && this.config.isStaticProxyMode()) {
            this.staticBackendPool = new BackendConnectionPool(this.config, this.workerGroup, ProxyRoute.staticUpstream(this.config));
         }
         this.watchGroupTermination(this.bossGroup);
         this.watchGroupTermination(this.workerGroup);

         try {
            ServerBootstrap bootstrap = ((ServerBootstrap)((ServerBootstrap)((ServerBootstrap)(new ServerBootstrap()).group(this.bossGroup, this.workerGroup).channel(NioServerSocketChannel.class)).option(ChannelOption.SO_BACKLOG, this.config.getBacklog())).option(ChannelOption.SO_REUSEADDR, true)).childOption(ChannelOption.TCP_NODELAY, true).childOption(ChannelOption.SO_KEEPALIVE, true).childHandler(new FrontendChannelInitializer(this.config, this.sslContext, this.backendPool, this.staticBackendPool, () -> this.state != HttpsReverseProxy.State.RUNNING, new Connections(), this.accessSessions));
            this.serverChannel = bootstrap.bind(this.config.getListenHost(), this.config.getListenPort()).sync().channel();
            this.serverChannel.closeFuture().addListener((ignored) -> this.checkDrainComplete());
         } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            this.stopNow();
            throw new IOException("HTTPS 监听被中断", e);
         } catch (Exception e) {
            this.stopNow();
            String var10002 = this.config.getListenHost();
            throw new IOException("HTTPS 监听绑定失败 (" + var10002 + ":" + this.config.getListenPort() + "): " + e.getMessage(), e);
         }
      }
   }

   private void watchGroupTermination(NioEventLoopGroup group) {
      group.terminationFuture().addListener((ignored) -> {
         if (this.groupTermination.decrementAndGet() == 0) {
            synchronized(this.lifecycleLock) {
               this.state = HttpsReverseProxy.State.TERMINATED;
               this.terminated.countDown();
            }
         }

      });
   }

   public int getBoundPort() {
      if (this.serverChannel != null) {
         SocketAddress var2 = this.serverChannel.localAddress();
         if (var2 instanceof InetSocketAddress) {
            InetSocketAddress address = (InetSocketAddress)var2;
            return address.getPort();
         }
      }

      return -1;
   }

   public boolean isRunning() {
      return this.state == HttpsReverseProxy.State.RUNNING;
   }

   public void stop() {
      synchronized(this.lifecycleLock) {
         if (this.state == HttpsReverseProxy.State.NEW) {
            return;
         }

         if (this.state != HttpsReverseProxy.State.RUNNING) {
            return;
         }

         this.state = HttpsReverseProxy.State.DRAINING;
         this.closeServer();
         this.backendPool.drain();
         if (this.staticBackendPool != null) {
            this.staticBackendPool.drain();
         }

         for(Channel client : this.clients) {
            if (!Boolean.TRUE.equals(client.attr(FrontendChannelInitializer.BUSY).get())) {
               client.close();
            }
         }

         if (this.config.getShutdownTimeoutMs() == 0) {
            this.workerGroup.next().execute(this::stopNow);
            return;
         }

         this.forceStopTask = this.workerGroup.next().schedule(this::stopNow, (long)this.config.getShutdownTimeoutMs(), TimeUnit.MILLISECONDS);
      }

      this.checkDrainComplete();
   }

   public void stopNow() {
      synchronized(this.lifecycleLock) {
         if (this.state == HttpsReverseProxy.State.NEW) {
            this.state = HttpsReverseProxy.State.TERMINATED;
            this.terminated.countDown();
         } else if (this.state != HttpsReverseProxy.State.STOPPING && this.state != HttpsReverseProxy.State.TERMINATED) {
            this.state = HttpsReverseProxy.State.STOPPING;
            if (this.forceStopTask != null) {
               this.forceStopTask.cancel(false);
            }

            this.closeServer();
            if (this.backendPool != null) {
               this.backendPool.close();
            }
            if (this.staticBackendPool != null) {
               this.staticBackendPool.close();
            }

            if (this.accessSessions != null) {
               this.accessSessions.clear();
            }
            this.clients.close();
            this.shutdownEventLoops();
         }
      }
   }

   private void closeServer() {
      if (this.serverChannel != null) {
         this.serverChannel.close();
      }

   }

   private void checkDrainComplete() {
      synchronized(this.lifecycleLock) {
         if (this.state == HttpsReverseProxy.State.DRAINING && this.activeConnections == 0) {
            this.state = HttpsReverseProxy.State.STOPPING;
            if (this.forceStopTask != null) {
               this.forceStopTask.cancel(false);
            }

            if (this.accessSessions != null) {
               this.accessSessions.clear();
            }
            this.backendPool.close();
            if (this.staticBackendPool != null) {
               this.staticBackendPool.close();
            }
            this.shutdownEventLoops();
         }
      }
   }

   private void shutdownEventLoops() {
      if (this.eventLoopShutdown.compareAndSet(false, true)) {
         if (this.bossGroup != null) {
            this.bossGroup.shutdownGracefully(0L, 0L, TimeUnit.MILLISECONDS);
         }

         if (this.workerGroup != null) {
            this.workerGroup.shutdownGracefully(0L, 0L, TimeUnit.MILLISECONDS);
         }

      }
   }

   public void awaitTermination() throws InterruptedException {
      if (this.state != HttpsReverseProxy.State.NEW) {
         this.terminated.await();
      }
   }

   public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
      if (timeout < 0L) {
         throw new IllegalArgumentException("timeout 不能为负数");
      } else if (unit == null) {
         throw new NullPointerException("unit");
      } else {
         return this.state == HttpsReverseProxy.State.NEW ? true : this.terminated.await(timeout, unit);
      }
   }

   int activeConnectionCount() {
      return this.activeConnections;
   }

   private static enum State {
      NEW,
      RUNNING,
      DRAINING,
      STOPPING,
      TERMINATED;

      private static State[] $values() {
         return new State[]{NEW, RUNNING, DRAINING, STOPPING, TERMINATED};
      }
   }

   private final class Connections implements FrontendChannelInitializer.ConnectionListener {
      public boolean acquire(Channel channel) {
         synchronized(HttpsReverseProxy.this.lifecycleLock) {
            if (HttpsReverseProxy.this.state == HttpsReverseProxy.State.RUNNING && HttpsReverseProxy.this.activeConnections < HttpsReverseProxy.this.config.getMaxConnections()) {
               ++HttpsReverseProxy.this.activeConnections;
               HttpsReverseProxy.this.clients.add(channel);
               return true;
            } else {
               return false;
            }
         }
      }

      public void released(Channel channel) {
         synchronized(HttpsReverseProxy.this.lifecycleLock) {
            HttpsReverseProxy.this.clients.remove(channel);
            HttpsReverseProxy.this.activeConnections = Math.max(0, HttpsReverseProxy.this.activeConnections - 1);
         }

         HttpsReverseProxy.this.checkDrainComplete();
      }
   }
}
