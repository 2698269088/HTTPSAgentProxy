package top.mcocet.rtc.proxy.netty;

import top.mcocet.rtc.config.ProxyConfig;

public record ProxyRoute(String host, int port, boolean staticUpstream) {
   public static ProxyRoute main(ProxyConfig config) {
      return new ProxyRoute(config.getTargetHost(), config.getTargetPort(), false);
   }

   public static ProxyRoute staticUpstream(ProxyConfig config) {
      return new ProxyRoute(config.getCamouflageStaticTargetHost(), config.getCamouflageStaticTargetPort(), true);
   }

   public String authority() {
      return ProxyConfig.formatHost(this.host) + (this.port == 80 ? "" : ":" + this.port);
   }
}
