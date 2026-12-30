package top.mcocet.rtc.proxy.netty;

import io.netty.channel.Channel;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.CombinedChannelDuplexHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.codec.http.HttpDecoderConfig;
import io.netty.handler.codec.http.HttpRequestDecoder;
import io.netty.handler.codec.http.HttpResponseEncoder;
import io.netty.handler.stream.ChunkedWriteHandler;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.timeout.WriteTimeoutHandler;
import io.netty.util.AttributeKey;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import top.mcocet.rtc.config.ProxyConfig;

public final class FrontendChannelInitializer extends ChannelInitializer<SocketChannel> {
   public static final AttributeKey<Boolean> BUSY = AttributeKey.valueOf("frontendRequestBusy");
   private final ProxyConfig config;
   private final SSLContext sslContext;
   private final BackendConnectionPool backendPool;
   private final BackendConnectionPool staticBackendPool;
   private final BooleanSupplier draining;
   private final ConnectionListener connections;
   private final AccessSessionManager sessions;

   public FrontendChannelInitializer(ProxyConfig config, SSLContext sslContext, BackendConnectionPool backendPool, BackendConnectionPool staticBackendPool, BooleanSupplier draining, ConnectionListener connections, AccessSessionManager sessions) {
      this.config = config;
      this.sslContext = sslContext;
      this.backendPool = backendPool;
      this.staticBackendPool = staticBackendPool;
      this.draining = draining;
      this.connections = connections;
      this.sessions = sessions;
   }

   protected void initChannel(SocketChannel channel) {
      if (!this.connections.acquire(channel)) {
         channel.close();
      } else {
         channel.closeFuture().addListener((ignored) -> this.connections.released(channel));
         channel.attr(BUSY).set(false);
         channel.config().setAutoRead(true);
         channel.config().setWriteBufferHighWaterMark(this.config.getWriteBufferHighWaterMark());
         channel.config().setWriteBufferLowWaterMark(this.config.getWriteBufferLowWaterMark());
         SSLEngine engine = this.sslContext.createSSLEngine();
         engine.setUseClientMode(false);
         List<String> supportedProtocols = List.of(engine.getSupportedProtocols());
         List<String> protocols = new ArrayList();

         for(String configured : this.config.getTlsProtocols()) {
            if (supportedProtocols.contains(configured)) {
               protocols.add(configured);
            }
         }

         if (protocols.isEmpty()) {
            throw new IllegalStateException("配置的 tls.protocols 均不受当前 JDK 支持: " + this.config.getTlsProtocols());
         } else {
            engine.setEnabledProtocols((String[])protocols.toArray(new String[0]));
            SslHandler ssl = new SslHandler(engine);
            ssl.setHandshakeTimeoutMillis((long)this.config.getTlsHandshakeTimeoutMs());
            ssl.setCloseNotifyTimeoutMillis((long)this.config.getTlsCloseNotifyTimeoutMs());
            ssl.setCloseNotifyFlushTimeoutMillis((long)this.config.getTlsCloseNotifyTimeoutMs());
            ssl.setCloseNotifyReadTimeoutMillis((long)this.config.getTlsCloseNotifyTimeoutMs());
            HttpDecoderConfig decoder = (new HttpDecoderConfig()).setMaxInitialLineLength(this.config.getMaxHeaderBytes()).setMaxHeaderSize(this.config.getMaxHeaderBytes()).setMaxChunkSize(this.config.getHttpMaxChunkBytes()).setValidateHeaders(true).setStrictLineParsing(true);
            channel.pipeline().addLast("ssl", ssl);
            channel.pipeline().addLast("writeTimeout", new WriteTimeoutHandler((long)this.config.getWriteTimeoutMs(), TimeUnit.MILLISECONDS));
            channel.pipeline().addLast("codec", new CombinedChannelDuplexHandler(new HttpRequestDecoder(decoder), new HttpResponseEncoder()));
            StaticSiteService staticSite = this.config.isCamouflageEnabled() ? new StaticSiteService(this.config) : null;
            channel.pipeline().addBefore("codec", "headerValidation", new StrictHeaderValidationHandler(this.config.getMaxHeaderBytes(), (long)this.config.getHeaderTimeoutMs(), staticSite));
            if (this.config.isCamouflageEnabled()) {
               channel.pipeline().addLast("chunkedWrite", new ChunkedWriteHandler());
               channel.pipeline().addLast("camouflage", new WebCamouflageHandler(this.config, this.sessions, staticSite, this.staticBackendPool, this.draining));
            }
            channel.pipeline().addLast("exchange", new FrontendExchangeHandler(this.config, this.backendPool, this.draining));
         }
      }
   }

   public interface ConnectionListener {
      boolean acquire(Channel var1);

      void released(Channel var1);
   }
}
