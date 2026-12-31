package top.mcocet.rtc.config;

import java.io.IOException;
import java.io.Reader;
import java.net.IDN;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;

public class ProxyConfig {
   public enum CamouflageMode { ENTRY, AUTH }

   private String listenHost = "0.0.0.0";
   private int listenPort = 8443;
   private String targetHost = "127.0.0.1";
   private int targetPort = 8080;
   private boolean preserveHost = false;
   private boolean rewriteLocation = true;
   private boolean verbose = false;
   private boolean camouflageEnabled = false;
   private Path camouflageWebRoot = Paths.get("web");
   private String camouflageEntryPath = "/secure-entry";
   private Set<String> camouflageEntryHosts = Set.of();
   private boolean camouflageRewriteJs = false;
   private CamouflageMode camouflageMode = CamouflageMode.ENTRY;
   private String camouflageAuthToken = "";
   private int camouflageAuthSessionHours = 12;
   private String camouflageStaticMode = "local";
   private String camouflageStaticTargetHost = "127.0.0.1";
   private int camouflageStaticTargetPort = 8081;
   private int connectTimeoutMs = 10000;
   private int readTimeoutMs = 60000;
   private int clientIdleTimeoutMs = 60000;
   private int maxHeaderBytes = 65536;
   private int maxConnections = 1024;
   private int workerThreads = Math.min(4, Runtime.getRuntime().availableProcessors());
   private int backendMaxConnections = 256;
   private int backendMaxIdle = 64;
   private int backendIdleTimeoutMs = 30000;
   private int backendAcquireTimeoutMs = 10000;
   private int headerTimeoutMs = 15000;
   private int tlsHandshakeTimeoutMs = 10000;
   private int writeTimeoutMs = 60000;
   private int shutdownTimeoutMs = 30000;
   private int backlog = 256;
   private int bossThreads = 1;
   private int backendMaxPendingAcquires = 1024;
   private List<String> tlsProtocols = List.of("TLSv1.3", "TLSv1.2");
   private int httpMaxChunkBytes = 16384;
   private int writeBufferHighWaterMark = 262144;
   private int writeBufferLowWaterMark = 131072;
   private int tlsCloseNotifyTimeoutMs = 1000;
   private int maxInterimResponses = 10;
   private Path keystorePath = Paths.get("certs", "server.p12");
   private boolean keystoreExplicit = false;
   private String storeType = null;
   private String keystorePassword = "changeit";
   private String keyPassword = null;
   private String alias = null;
   private Path certPath = null;
   private Path keyPath = null;
   private String cn = "localhost";
   private String san = "";
   private int certDays = 3650;
   private int keySize = 2048;
   private boolean regenCert = false;
   private boolean exportPem = true;
   private boolean help = false;
   private static final Set<String> CONFIG_KEYS = Set.of("listen.host", "listen.port", "listen.backlog", "target.host", "target.port", "preserve.host", "rewrite.location", "verbose", "connect.timeout.ms", "read.timeout.ms", "client.idle.timeout.ms", "header.timeout.ms", "tls.handshake.timeout.ms", "write.timeout.ms", "max.header.bytes", "max.connections", "worker.threads", "boss.threads", "backend.max.connections", "backend.max.idle", "backend.idle.timeout.ms", "backend.acquire.timeout.ms", "backend.max.pending.acquires", "shutdown.timeout.ms", "max.interim.responses", "tls.protocols", "tls.close.notify.timeout.ms", "http.max.chunk.bytes", "write.buffer.high.water.mark", "write.buffer.low.water.mark", "keystore.path", "keystore.password", "key.password", "keystore.type", "cert.alias", "cert.path", "key.path", "cert.cn", "cert.san", "cert.days", "cert.key.size", "cert.regen", "cert.export.pem", "camouflage.enabled", "camouflage.web.root", "camouflage.entry.path", "camouflage.entry.hosts", "camouflage.rewrite.js", "camouflage.mode", "camouflage.auth.token", "camouflage.auth.session.hours", "camouflage.static.mode", "camouflage.static.target.host", "camouflage.static.target.port");

   public static ProxyConfig load(Path configFile) throws IOException {
      Path absolute = configFile.toAbsolutePath().normalize();
      if (!Files.isRegularFile(absolute, new LinkOption[0])) {
         throw new IOException("配置文件不存在或不是普通文件: " + absolute);
      } else {
         Properties properties = new Properties();
         Reader reader = Files.newBufferedReader(absolute, StandardCharsets.UTF_8);

         try {
            properties.load(reader);
         } catch (Throwable var9) {
            if (reader != null) {
               try {
                  reader.close();
               } catch (Throwable var8) {
                  var9.addSuppressed(var8);
               }
            }

            throw var9;
         }

         if (reader != null) {
            reader.close();
         }

         for(String key : properties.stringPropertyNames()) {
            if (!CONFIG_KEYS.contains(key)) {
               throw new IllegalArgumentException("未知配置项: " + key);
            }
         }

         ProxyConfig cfg = new ProxyConfig();
         cfg.listenHost = configString(properties, "listen.host", cfg.listenHost);
         cfg.listenPort = configInt(properties, "listen.port", cfg.listenPort);
         cfg.targetHost = configString(properties, "target.host", cfg.targetHost);
         cfg.targetPort = configInt(properties, "target.port", cfg.targetPort);
         cfg.preserveHost = configBoolean(properties, "preserve.host", cfg.preserveHost);
         cfg.rewriteLocation = configBoolean(properties, "rewrite.location", cfg.rewriteLocation);
         cfg.verbose = configBoolean(properties, "verbose", cfg.verbose);
         cfg.camouflageEnabled = configBoolean(properties, "camouflage.enabled", cfg.camouflageEnabled);
         cfg.camouflageEntryPath = configString(properties, "camouflage.entry.path", cfg.camouflageEntryPath);
         cfg.camouflageEntryHosts = parseCamouflageEntryHosts(configString(properties, "camouflage.entry.hosts", ""));
         cfg.camouflageRewriteJs = configBoolean(properties, "camouflage.rewrite.js", cfg.camouflageRewriteJs);
         cfg.camouflageMode = parseCamouflageMode(configString(properties, "camouflage.mode", cfg.camouflageMode.name()));
         cfg.camouflageAuthToken = configSecret(properties, "camouflage.auth.token", cfg.camouflageAuthToken);
         cfg.camouflageAuthSessionHours = configInt(properties, "camouflage.auth.session.hours", cfg.camouflageAuthSessionHours);
         cfg.camouflageStaticMode = configString(properties, "camouflage.static.mode", cfg.camouflageStaticMode).toLowerCase(Locale.ROOT);
         cfg.camouflageStaticTargetHost = configString(properties, "camouflage.static.target.host", cfg.camouflageStaticTargetHost);
         cfg.camouflageStaticTargetPort = configInt(properties, "camouflage.static.target.port", cfg.camouflageStaticTargetPort);
         cfg.connectTimeoutMs = configInt(properties, "connect.timeout.ms", cfg.connectTimeoutMs);
         cfg.readTimeoutMs = configInt(properties, "read.timeout.ms", cfg.readTimeoutMs);
         cfg.clientIdleTimeoutMs = configInt(properties, "client.idle.timeout.ms", cfg.clientIdleTimeoutMs);
         cfg.headerTimeoutMs = configInt(properties, "header.timeout.ms", cfg.headerTimeoutMs);
         cfg.tlsHandshakeTimeoutMs = configInt(properties, "tls.handshake.timeout.ms", cfg.tlsHandshakeTimeoutMs);
         cfg.writeTimeoutMs = configInt(properties, "write.timeout.ms", cfg.writeTimeoutMs);
         cfg.maxHeaderBytes = configInt(properties, "max.header.bytes", cfg.maxHeaderBytes);
         cfg.maxConnections = configInt(properties, "max.connections", cfg.maxConnections);
         cfg.workerThreads = configInt(properties, "worker.threads", cfg.workerThreads);
         cfg.bossThreads = configInt(properties, "boss.threads", cfg.bossThreads);
         cfg.backlog = configInt(properties, "listen.backlog", cfg.backlog);
         cfg.backendMaxConnections = configInt(properties, "backend.max.connections", cfg.backendMaxConnections);
         cfg.backendMaxIdle = configInt(properties, "backend.max.idle", cfg.backendMaxIdle);
         cfg.backendIdleTimeoutMs = configInt(properties, "backend.idle.timeout.ms", cfg.backendIdleTimeoutMs);
         cfg.backendAcquireTimeoutMs = configInt(properties, "backend.acquire.timeout.ms", cfg.backendAcquireTimeoutMs);
         cfg.backendMaxPendingAcquires = configInt(properties, "backend.max.pending.acquires", cfg.backendMaxPendingAcquires);
         cfg.shutdownTimeoutMs = configInt(properties, "shutdown.timeout.ms", cfg.shutdownTimeoutMs);
         cfg.maxInterimResponses = configInt(properties, "max.interim.responses", cfg.maxInterimResponses);
         cfg.tlsProtocols = parseProtocols(configString(properties, "tls.protocols", String.join(",", cfg.tlsProtocols)));
         cfg.tlsCloseNotifyTimeoutMs = configInt(properties, "tls.close.notify.timeout.ms", cfg.tlsCloseNotifyTimeoutMs);
         cfg.httpMaxChunkBytes = configInt(properties, "http.max.chunk.bytes", cfg.httpMaxChunkBytes);
         cfg.writeBufferHighWaterMark = configInt(properties, "write.buffer.high.water.mark", cfg.writeBufferHighWaterMark);
         cfg.writeBufferLowWaterMark = configInt(properties, "write.buffer.low.water.mark", cfg.writeBufferLowWaterMark);
         Path baseDir = absolute.getParent() != null ? absolute.getParent() : Paths.get("").toAbsolutePath();
         String webRoot = configString(properties, "camouflage.web.root", cfg.camouflageWebRoot.toString());
         if (cfg.camouflageEnabled && webRoot.isBlank()) {
            throw new IllegalArgumentException("启用网页伪装时 camouflage.web.root 不能为空");
         }
         cfg.camouflageWebRoot = resolvePath(baseDir, webRoot);
         cfg.keystorePath = resolvePath(baseDir, configString(properties, "keystore.path", cfg.keystorePath.toString()));
         cfg.keystorePassword = configSecret(properties, "keystore.password", cfg.keystorePassword);
         cfg.keyPassword = configOptionalSecret(properties, "key.password");
         String storeType = configOptional(properties, "keystore.type");
         cfg.storeType = storeType == null ? null : storeType.toUpperCase(Locale.ROOT);
         cfg.alias = configOptional(properties, "cert.alias");
         String certPath = configOptional(properties, "cert.path");
         String keyPath = configOptional(properties, "key.path");
         cfg.certPath = certPath == null ? null : resolvePath(baseDir, certPath);
         cfg.keyPath = keyPath == null ? null : resolvePath(baseDir, keyPath);
         cfg.cn = configString(properties, "cert.cn", cfg.cn);
         cfg.san = configString(properties, "cert.san", cfg.san);
         cfg.certDays = configInt(properties, "cert.days", cfg.certDays);
         cfg.keySize = configInt(properties, "cert.key.size", cfg.keySize);
         cfg.regenCert = configBoolean(properties, "cert.regen", cfg.regenCert);
         cfg.exportPem = configBoolean(properties, "cert.export.pem", cfg.exportPem);
         cfg.keystoreExplicit = false;
         cfg.validate();
         return cfg;
      }
   }

   private static String configString(Properties properties, String key, String defaultValue) {
      String value = properties.getProperty(key);
      return value == null ? defaultValue : value.trim();
   }

   private static String configOptional(Properties properties, String key) {
      String value = properties.getProperty(key);
      return value != null && !value.trim().isEmpty() ? value.trim() : null;
   }

   private static String configSecret(Properties properties, String key, String defaultValue) {
      String value = properties.getProperty(key);
      return value == null ? defaultValue : value;
   }

   private static String configOptionalSecret(Properties properties, String key) {
      String value = properties.getProperty(key);
      return value != null && !value.isBlank() ? value : null;
   }

   private static int configInt(Properties properties, String key, int defaultValue) {
      String value = properties.getProperty(key);
      if (value == null) {
         return defaultValue;
      } else {
         try {
            return Integer.parseInt(value.trim());
         } catch (NumberFormatException var5) {
            throw new IllegalArgumentException("配置项 " + key + " 需要整数，收到: " + value);
         }
      }
   }

   private static CamouflageMode parseCamouflageMode(String value) {
      return switch (value.trim().toLowerCase(Locale.ROOT)) {
         case "entry" -> CamouflageMode.ENTRY;
         case "auth" -> CamouflageMode.AUTH;
         default -> throw new IllegalArgumentException("camouflage.mode 仅支持 entry（安全入口）或 auth（令牌认证），收到: " + value);
      };
   }

   private static Set<String> parseCamouflageEntryHosts(String value) {
      if (value == null || value.isBlank()) {
         return Set.of();
      }
      Set<String> hosts = new LinkedHashSet();
      for(String part : value.split(",", -1)) {
         if (!part.isBlank()) {
            String normalized = normalizeHost(part, false);
            if (normalized == null) {
               throw new IllegalArgumentException("camouflage.entry.hosts 仅支持不带端口的域名、IPv4 或 IPv6 地址，收到: " + part.trim());
            }
            hosts.add(normalized);
         }
      }
      return Set.copyOf(hosts);
   }

   private static String normalizeHost(String value, boolean allowPort) {
      if (value == null) {
         return null;
      }
      String host = value.trim();
      if (host.isEmpty() || host.length() > 1024) {
         return null;
      }
      if (host.startsWith("[")) {
         int close = host.indexOf(93);
         if (close < 0) {
            return null;
         }
         String remainder = host.substring(close + 1);
         if (!remainder.isEmpty() && (!allowPort || !remainder.startsWith(":") || !validHostPort(remainder.substring(1)))) {
            return null;
         }
         String address = host.substring(1, close);
         return address.indexOf(58) >= 0 ? normalizeIpv6(address) : null;
      }
      int firstColon = host.indexOf(58);
      if (firstColon >= 0 && firstColon == host.lastIndexOf(58)) {
         if (!allowPort || !validHostPort(host.substring(firstColon + 1))) {
            return null;
         }
         host = host.substring(0, firstColon);
      } else if (firstColon >= 0) {
         return normalizeIpv6(host);
      }
      if (host.endsWith(".") && host.indexOf(58) < 0) {
         host = host.substring(0, host.length() - 1);
      }
      if (host.isEmpty()) {
         return null;
      }
      if (host.chars().allMatch((ch) -> ch == 46 || ch >= 48 && ch <= 57)) {
         return normalizeIpv4(host);
      }
      try {
         String domain = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
         return domain.isEmpty() || domain.length() > 253 ? null : domain;
      } catch (IllegalArgumentException e) {
         return null;
      }
   }

   private static boolean validHostPort(String value) {
      if (value.isEmpty() || value.length() > 5 || !value.chars().allMatch((ch) -> ch >= 48 && ch <= 57)) {
         return false;
      }
      try {
         int port = Integer.parseInt(value);
         return port >= 1 && port <= 65535;
      } catch (NumberFormatException e) {
         return false;
      }
   }

   private static String normalizeIpv4(String value) {
      String[] parts = value.split("\\.", -1);
      if (parts.length != 4) {
         return null;
      }
      StringBuilder normalized = new StringBuilder();
      for(String part : parts) {
         if (part.isEmpty() || part.length() > 3 || !part.chars().allMatch((ch) -> ch >= 48 && ch <= 57)) {
            return null;
         }
         int octet;
         try {
            octet = Integer.parseInt(part);
         } catch (NumberFormatException e) {
            return null;
         }
         if (octet > 255) {
            return null;
         }
         if (normalized.length() > 0) {
            normalized.append('.');
         }
         normalized.append(octet);
      }
      return normalized.toString();
   }

   private static String normalizeIpv6(String value) {
      if (value.isBlank() || value.indexOf(37) >= 0) {
         return null;
      }
      try {
         return InetAddress.getByName(value).getHostAddress().toLowerCase(Locale.ROOT);
      } catch (UnknownHostException e) {
         return null;
      }
   }

   private static boolean configBoolean(Properties properties, String key, boolean defaultValue) {
      String value = properties.getProperty(key);
      if (value == null) {
         return defaultValue;
      } else {
         String normalized = value.trim().toLowerCase(Locale.ROOT);
         if (normalized.equals("true")) {
            return true;
         } else if (normalized.equals("false")) {
            return false;
         } else {
            throw new IllegalArgumentException("配置项 " + key + " 仅支持 true 或 false，收到: " + value);
         }
      }
   }

   private static List<String> parseProtocols(String value) {
      List<String> protocols = new ArrayList();

      for(String part : value.split(",")) {
         String protocol = part.trim();
         if (!protocol.isEmpty()) {
            if (protocol.equalsIgnoreCase("TLSv1.2")) {
               protocol = "TLSv1.2";
            } else {
               if (!protocol.equalsIgnoreCase("TLSv1.3")) {
                  throw new IllegalArgumentException("配置项 tls.protocols 仅支持 TLSv1.2 和 TLSv1.3，收到: " + protocol);
               }

               protocol = "TLSv1.3";
            }

            if (!protocols.contains(protocol)) {
               protocols.add(protocol);
            }
         }
      }

      if (protocols.isEmpty()) {
         throw new IllegalArgumentException("配置项 tls.protocols 不能为空");
      } else {
         return List.copyOf(protocols);
      }
   }

   private static Path resolvePath(Path baseDir, String value) {
      Path path = Paths.get(value);
      return (path.isAbsolute() ? path : baseDir.resolve(path)).normalize();
   }

   public static ProxyConfig parse(String[] args) {
      ProxyConfig cfg = new ProxyConfig();

      for(String arg : args) {
         if ("-h".equals(arg) || "--help".equals(arg)) {
            cfg.help = true;
            return cfg;
         }
      }

      for(int i = 0; i < args.length; ++i) {
         String arg = args[i];
         if (!arg.startsWith("-")) {
            throw new IllegalArgumentException("无法识别的参数: " + arg + "（如需指定选项请使用 --help 查看用法）");
         }

         String name = arg;
         String inlineValue = null;
         int eq = arg.indexOf(61);
         if (eq > 0) {
            name = arg.substring(0, eq);
            inlineValue = arg.substring(eq + 1);
         }

         switch (name) {
            case "-h":
            case "--help":
               cfg.help = true;
               break;
            case "-v":
            case "--verbose":
               cfg.verbose = true;
               break;
            case "--preserve-host":
               cfg.preserveHost = true;
               break;
            case "--no-rewrite-location":
               cfg.rewriteLocation = false;
               break;
            case "--regen-cert":
               cfg.regenCert = true;
               break;
            case "--no-pem-export":
               cfg.exportPem = false;
               break;
            case "-p":
            case "--listen-port":
               cfg.listenPort = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--listen-host":
               cfg.listenHost = valueOf(name, inlineValue, args, i);
               break;
            case "-t":
            case "--target":
               cfg.parseTarget(valueOf(name, inlineValue, args, i));
               break;
            case "--target-host":
               cfg.targetHost = valueOf(name, inlineValue, args, i);
               break;
            case "--target-port":
               cfg.targetPort = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--connect-timeout":
               cfg.connectTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--read-timeout":
               cfg.readTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--client-timeout":
               cfg.clientIdleTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--max-header-size":
               cfg.maxHeaderBytes = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--max-connections":
               cfg.maxConnections = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--worker-threads":
               cfg.workerThreads = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--backend-max-connections":
               cfg.backendMaxConnections = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--backend-max-idle":
               cfg.backendMaxIdle = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--backend-idle-timeout":
               cfg.backendIdleTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--backend-acquire-timeout":
               cfg.backendAcquireTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--header-timeout":
               cfg.headerTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--tls-handshake-timeout":
               cfg.tlsHandshakeTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--write-timeout":
               cfg.writeTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--shutdown-timeout":
               cfg.shutdownTimeoutMs = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--keystore":
            case "--ks":
               cfg.keystorePath = Paths.get(valueOf(name, inlineValue, args, i));
               cfg.keystoreExplicit = true;
               break;
            case "--storetype":
               cfg.storeType = valueOf(name, inlineValue, args, i).toUpperCase();
               break;
            case "--keystore-password":
            case "--storepass":
               cfg.keystorePassword = valueOf(name, inlineValue, args, i);
               break;
            case "--key-password":
            case "--keypass":
               cfg.keyPassword = valueOf(name, inlineValue, args, i);
               break;
            case "--alias":
               cfg.alias = valueOf(name, inlineValue, args, i);
               break;
            case "--cert":
               cfg.certPath = Paths.get(valueOf(name, inlineValue, args, i));
               break;
            case "--key":
               cfg.keyPath = Paths.get(valueOf(name, inlineValue, args, i));
               break;
            case "--cn":
               cfg.cn = valueOf(name, inlineValue, args, i);
               break;
            case "--san":
               cfg.san = valueOf(name, inlineValue, args, i);
               break;
            case "--cert-days":
               cfg.certDays = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            case "--key-size":
               cfg.keySize = parseInt(valueOf(name, inlineValue, args, i), name);
               break;
            default:
               throw new IllegalArgumentException("未知选项: " + name + "（使用 --help 查看支持的选项）");
         }

         if (inlineValue == null && consumesValue(name)) {
            ++i;
         }
      }

      cfg.validate();
      return cfg;
   }

   private static boolean consumesValue(String name) {
      boolean var10000;
      switch (name) {
         case "-h":
         case "--help":
         case "-v":
         case "--verbose":
         case "--preserve-host":
         case "--no-rewrite-location":
         case "--regen-cert":
         case "--no-pem-export":
            var10000 = false;
            break;
         default:
            var10000 = true;
      }

      return var10000;
   }

   private static String valueOf(String name, String inlineValue, String[] args, int index) {
      if (inlineValue != null) {
         return inlineValue;
      } else if (index + 1 >= args.length) {
         throw new IllegalArgumentException("选项 " + name + " 缺少参数值");
      } else {
         return args[index + 1];
      }
   }

   private static int parseInt(String s, String optionName) {
      try {
         return Integer.parseInt(s.trim());
      } catch (NumberFormatException var3) {
         throw new IllegalArgumentException("选项 " + optionName + " 需要整数，收到: " + s);
      }
   }

   private void parseTarget(String value) {
      String v = value.trim();
      boolean httpScheme = false;
      if (v.startsWith("http://")) {
         v = v.substring("http://".length());
         httpScheme = true;
      } else if (v.startsWith("https://")) {
         throw new IllegalArgumentException("--target 后端必须为 HTTP 服务（本工具在 HTTPS 与后端 HTTP 之间做转换）");
      }

      if (v.endsWith("/")) {
         v = v.substring(0, v.length() - 1);
      }

      if (v.isEmpty()) {
         throw new IllegalArgumentException("--target 不能为空");
      } else if (v.indexOf(47) < 0 && v.indexOf(63) < 0 && v.indexOf(35) < 0) {
         boolean explicitPort = false;
         if (v.startsWith("[")) {
            int close = v.indexOf(93);
            if (close < 0) {
               throw new IllegalArgumentException("--target IPv6 地址格式错误: " + value);
            }

            this.targetHost = v.substring(1, close);
            if (close + 1 < v.length()) {
               if (v.charAt(close + 1) != ':') {
                  throw new IllegalArgumentException("--target 格式错误: " + value);
               }

               this.targetPort = parseInt(v.substring(close + 2), "--target");
               explicitPort = true;
            }
         } else {
            int colon = v.lastIndexOf(58);
            if (colon >= 0 && v.indexOf(58) == colon) {
               this.targetHost = v.substring(0, colon);
               this.targetPort = parseInt(v.substring(colon + 1), "--target");
               explicitPort = true;
            } else {
               this.targetHost = v;
            }
         }

         if (httpScheme && !explicitPort) {
            this.targetPort = 80;
         }

      } else {
         throw new IllegalArgumentException("--target 仅支持 host:port 格式，不支持路径、查询或片段: " + value);
      }
   }

   private void validate() {
      if (!this.help) {
         this.validateCamouflage();
         if (this.listenHost != null && !this.listenHost.isBlank()) {
            if (this.listenPort >= 0 && this.listenPort <= 65535) {
               if (this.targetHost != null && !this.targetHost.isBlank()) {
                  if (this.targetPort >= 1 && this.targetPort <= 65535) {
                     if (this.connectTimeoutMs >= 1 && this.readTimeoutMs >= 1 && this.clientIdleTimeoutMs >= 1 && this.backendIdleTimeoutMs >= 1 && this.backendAcquireTimeoutMs >= 1 && this.headerTimeoutMs >= 1 && this.tlsHandshakeTimeoutMs >= 1 && this.writeTimeoutMs >= 1) {
                        if (this.shutdownTimeoutMs < 0) {
                           throw new IllegalArgumentException("shutdown.timeout.ms 不能为负数");
                        } else if (this.maxConnections >= 1 && this.backendMaxConnections >= 1) {
                           if (this.workerThreads >= 1 && this.workerThreads <= 64) {
                              if (this.backendMaxIdle >= 0 && this.backendMaxIdle <= this.backendMaxConnections) {
                                 if (this.maxHeaderBytes >= 4096 && this.maxHeaderBytes <= 4194304) {
                                    if (this.backlog >= 1 && this.backlog <= 65535) {
                                       if (this.bossThreads >= 1 && this.bossThreads <= 64) {
                                          if (this.backendMaxPendingAcquires < 1) {
                                             throw new IllegalArgumentException("backend.max.pending.acquires 必须大于 0");
                                          } else if (this.maxInterimResponses >= 1 && this.maxInterimResponses <= 100) {
                                             if (this.tlsCloseNotifyTimeoutMs >= 1 && this.tlsCloseNotifyTimeoutMs <= 60000) {
                                                if (this.httpMaxChunkBytes >= 1024 && this.httpMaxChunkBytes <= 1048576) {
                                                   if (this.writeBufferHighWaterMark > this.writeBufferLowWaterMark && this.writeBufferLowWaterMark >= 1) {
                                                      if (this.tlsProtocols != null && !this.tlsProtocols.isEmpty()) {
                                                         if (this.certPath == null != (this.keyPath == null)) {
                                                            throw new IllegalArgumentException("使用 PEM 证书导入时，必须同时配置 cert.path 和 key.path");
                                                         } else if (this.certPath != null && this.keystoreExplicit) {
                                                            throw new IllegalArgumentException("cert.path/key.path（PEM 导入）与显式指定 keystore.path（证书库导入）不能同时使用");
                                                         } else if (this.storeType != null && !this.storeType.equals("PKCS12") && !this.storeType.equals("JKS")) {
                                                            throw new IllegalArgumentException("keystore.type 仅支持 PKCS12 或 JKS");
                                                         } else {
                                                            if (this.keystorePassword == null) {
                                                               this.keystorePassword = "";
                                                            }

                                                            if (this.certPath != null) {
                                                               if (!Files.exists(this.certPath, new LinkOption[0])) {
                                                                  throw new IllegalArgumentException("证书文件不存在: " + this.certPath);
                                                               }

                                                               if (!Files.exists(this.keyPath, new LinkOption[0])) {
                                                                  throw new IllegalArgumentException("私钥文件不存在: " + this.keyPath);
                                                               }
                                                            } else if (this.isAutoGenerateMode()) {
                                                               if (this.cn == null || this.cn.isBlank()) {
                                                                  throw new IllegalArgumentException("cert.cn 不能为空");
                                                               }

                                                               if (this.certDays < 1) {
                                                                  throw new IllegalArgumentException("cert.days 必须大于 0");
                                                               }

                                                               if (this.keySize < 1024 || this.keySize > 16384) {
                                                                  throw new IllegalArgumentException("cert.key.size 必须在 1024 ~ 16384 之间（推荐 2048 或 4096）");
                                                               }
                                                            }

                                                         }
                                                      } else {
                                                         throw new IllegalArgumentException("tls.protocols 不能为空");
                                                      }
                                                   } else {
                                                      throw new IllegalArgumentException("write.buffer.high.water.mark 必须大于 write.buffer.low.water.mark 且均为正数");
                                                   }
                                                } else {
                                                   throw new IllegalArgumentException("http.max.chunk.bytes 需在 1024 ~ 1048576 之间");
                                                }
                                             } else {
                                                throw new IllegalArgumentException("tls.close.notify.timeout.ms 需在 1 ~ 60000 之间");
                                             }
                                          } else {
                                             throw new IllegalArgumentException("max.interim.responses 需在 1 ~ 100 之间");
                                          }
                                       } else {
                                          throw new IllegalArgumentException("boss.threads 需在 1 ~ 64 之间");
                                       }
                                    } else {
                                       throw new IllegalArgumentException("listen.backlog 需在 1 ~ 65535 之间");
                                    }
                                 } else {
                                    throw new IllegalArgumentException("max.header.bytes 需在 4096 ~ 4194304 字节之间");
                                 }
                              } else {
                                 throw new IllegalArgumentException("backend.max.idle 必须在 0 ~ backend.max.connections 之间");
                              }
                           } else {
                              throw new IllegalArgumentException("worker.threads 必须在 1 ~ 64 之间");
                           }
                        } else {
                           throw new IllegalArgumentException("最大连接数必须大于 0");
                        }
                     } else {
                        throw new IllegalArgumentException("超时时间必须大于 0 毫秒");
                     }
                  } else {
                     throw new IllegalArgumentException("target.port 必须在 1~65535 之间: " + this.targetPort);
                  }
               } else {
                  throw new IllegalArgumentException("target.host 不能为空");
               }
            } else {
               throw new IllegalArgumentException("listen.port 必须在 0~65535 之间: " + this.listenPort);
            }
         } else {
            throw new IllegalArgumentException("listen.host 不能为空");
         }
      }
   }

   private void validateCamouflage() {
      if (!this.camouflageStaticMode.equals("local") && !this.camouflageStaticMode.equals("proxy")) {
         throw new IllegalArgumentException("camouflage.static.mode 仅支持 local 或 proxy");
      }
      if (this.camouflageStaticMode.equals("proxy")) {
         if (this.camouflageStaticTargetHost == null || this.camouflageStaticTargetHost.isBlank()) {
            throw new IllegalArgumentException("camouflage.static.target.host 不能为空");
         }
         if (this.camouflageStaticTargetPort < 1 || this.camouflageStaticTargetPort > 65535) {
            throw new IllegalArgumentException("camouflage.static.target.port 必须在 1 ~ 65535 之间");
         }
      }
      if (this.camouflageMode == CamouflageMode.AUTH && !this.camouflageEnabled) {
         throw new IllegalArgumentException("camouflage.mode=auth 需要先启用 camouflage.enabled");
      }
      if (this.camouflageMode == CamouflageMode.AUTH && this.camouflageRewriteJs) {
         throw new IllegalArgumentException("登录放行模式与前缀 JS 重写不能同时启用；登录模式会按原路径转发所有已认证请求");
      }
      if (this.camouflageMode == CamouflageMode.AUTH) {
         if (this.camouflageAuthToken == null || this.camouflageAuthToken.isBlank() || this.camouflageAuthToken.length() < 8) {
            throw new IllegalArgumentException("启用登录模式时 camouflage.auth.token 不能为空且至少需要 8 个字符");
         }
         if (this.camouflageAuthSessionHours < 1 || this.camouflageAuthSessionHours > 168) {
            throw new IllegalArgumentException("camouflage.auth.session.hours 需在 1 ~ 168 之间");
         }
      }
      if (this.camouflageRewriteJs && !this.camouflageEnabled) {
         throw new IllegalArgumentException("camouflage.rewrite.js=true 需要先启用 camouflage.enabled");
      }
      if (!this.camouflageEnabled) {
         return;
      }
      String path = this.camouflageEntryPath;
      if (path == null || path.isBlank() || path.equals("/") || !path.startsWith("/") || path.endsWith("/")
            || path.contains("?") || path.contains("#") || path.contains("\\") || path.contains("%")) {
         throw new IllegalArgumentException("camouflage.entry.path 必须是以 / 开头、无末尾 / 的规范化非根路径，且不能包含查询、片段、反斜杠或编码字符");
      }
      for (String segment : path.substring(1).split("/", -1)) {
         if (segment.isEmpty() || segment.equals(".") || segment.equals("..")) {
            throw new IllegalArgumentException("camouflage.entry.path 不能包含空路径段或点路径段");
         }
      }
      try {
         if (!path.equals(URI.create(path).getRawPath())) {
            throw new IllegalArgumentException("camouflage.entry.path 必须是纯路径");
         }
      } catch (IllegalArgumentException e) {
         throw new IllegalArgumentException("camouflage.entry.path 格式非法: " + path, e);
      }
   }

   public boolean isPemMode() {
      return this.certPath != null;
   }

   public boolean isAutoGenerateMode() {
      if (this.isPemMode()) {
         return false;
      } else if (this.regenCert) {
         return true;
      } else {
         return !Files.exists(this.keystorePath, new LinkOption[0]);
      }
   }

   public String effectiveStoreType() {
      if (this.storeType != null) {
         return this.storeType;
      } else {
         String fileName = this.keystorePath.getFileName().toString().toLowerCase();
         return fileName.endsWith(".jks") ? "JKS" : "PKCS12";
      }
   }

   public char[] storePasswordChars() {
      return this.keystorePassword.toCharArray();
   }

   public char[] effectiveKeyPasswordChars() {
      return (this.keyPassword != null ? this.keyPassword : this.keystorePassword).toCharArray();
   }

   public String backendAuthority() {
      String var10000 = formatHost(this.targetHost);
      return var10000 + (this.targetPort == 80 ? "" : ":" + this.targetPort);
   }

   public static String formatHost(String host) {
      return host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host;
   }

   private Path siblingPem(String ext) {
      String fileName = this.keystorePath.getFileName().toString();
      int dot = fileName.lastIndexOf(46);
      String base = dot > 0 ? fileName.substring(0, dot) : fileName;
      Path parent = this.keystorePath.toAbsolutePath().getParent();
      return parent.resolve(base + ext);
   }

   public Path exportedCertPemPath() {
      return this.siblingPem(".crt");
   }

   public Path exportedKeyPemPath() {
      return this.siblingPem(".key");
   }

   public String getListenHost() {
      return this.listenHost;
   }

   public int getListenPort() {
      return this.listenPort;
   }

   public String getTargetHost() {
      return this.targetHost;
   }

   public int getTargetPort() {
      return this.targetPort;
   }

   public boolean isPreserveHost() {
      return this.preserveHost;
   }

   public boolean isRewriteLocation() {
      return this.rewriteLocation;
   }

   public boolean isVerbose() {
      return this.verbose;
   }

   public boolean isCamouflageEnabled() {
      return this.camouflageEnabled;
   }

   public Path getCamouflageWebRoot() {
      return this.camouflageWebRoot;
   }

   public String getCamouflageEntryPath() {
      return this.camouflageEntryPath;
   }

   public Set<String> getCamouflageEntryHosts() {
      return this.camouflageEntryHosts;
   }

   public boolean isCamouflageHostAllowed(String hostHeader) {
      if (this.camouflageEntryHosts.isEmpty()) {
         return true;
      }
      String normalized = normalizeHost(hostHeader, true);
      return normalized != null && this.camouflageEntryHosts.contains(normalized);
   }

   public boolean isCamouflageRewriteJs() {
      return this.camouflageRewriteJs;
   }

   public CamouflageMode getCamouflageMode() {
      return this.camouflageMode;
   }

   public boolean isCamouflageAuthMode() {
      return this.camouflageMode == CamouflageMode.AUTH;
   }

   public String getCamouflageAuthToken() {
      return this.camouflageAuthToken;
   }

   public int getCamouflageAuthSessionHours() {
      return this.camouflageAuthSessionHours;
   }

   public String getCamouflageStaticMode() {
      return this.camouflageStaticMode;
   }

   public boolean isStaticProxyMode() {
      return this.camouflageStaticMode.equals("proxy");
   }

   public String getCamouflageStaticTargetHost() {
      return this.camouflageStaticTargetHost;
   }

   public int getCamouflageStaticTargetPort() {
      return this.camouflageStaticTargetPort;
   }

   public boolean isCamouflageEntry(String target) {
      if (!this.camouflageEnabled) {
         return false;
      }
      try {
         String path = URI.create(target).getRawPath();
         return path != null && (path.equals(this.camouflageEntryPath) || path.startsWith(this.camouflageEntryPath + "/"));
      } catch (IllegalArgumentException e) {
         return false;
      }
   }

   public String mapCamouflageTarget(String originTarget) {
      if (!this.camouflageEnabled || this.camouflageMode == CamouflageMode.AUTH || !this.isCamouflageEntry(originTarget)) {
         return originTarget;
      }
      String suffix = originTarget.substring(this.camouflageEntryPath.length());
      if (suffix.isEmpty()) {
         return "/";
      }
      if (suffix.startsWith("?") || suffix.startsWith("#")) {
         return "/" + suffix;
      }
      return suffix;
   }

   public int getConnectTimeoutMs() {
      return this.connectTimeoutMs;
   }

   public int getReadTimeoutMs() {
      return this.readTimeoutMs;
   }

   public int getClientIdleTimeoutMs() {
      return this.clientIdleTimeoutMs;
   }

   public int getMaxHeaderBytes() {
      return this.maxHeaderBytes;
   }

   public int getMaxConnections() {
      return this.maxConnections;
   }

   public int getWorkerThreads() {
      return this.workerThreads;
   }

   public int getBackendMaxConnections() {
      return this.backendMaxConnections;
   }

   public int getBackendMaxIdle() {
      return this.backendMaxIdle;
   }

   public int getBackendIdleTimeoutMs() {
      return this.backendIdleTimeoutMs;
   }

   public int getBackendAcquireTimeoutMs() {
      return this.backendAcquireTimeoutMs;
   }

   public int getHeaderTimeoutMs() {
      return this.headerTimeoutMs;
   }

   public int getTlsHandshakeTimeoutMs() {
      return this.tlsHandshakeTimeoutMs;
   }

   public int getWriteTimeoutMs() {
      return this.writeTimeoutMs;
   }

   public int getShutdownTimeoutMs() {
      return this.shutdownTimeoutMs;
   }

   public int getBacklog() {
      return this.backlog;
   }

   public int getBossThreads() {
      return this.bossThreads;
   }

   public int getBackendMaxPendingAcquires() {
      return this.backendMaxPendingAcquires;
   }

   public List<String> getTlsProtocols() {
      return this.tlsProtocols;
   }

   public int getHttpMaxChunkBytes() {
      return this.httpMaxChunkBytes;
   }

   public int getWriteBufferHighWaterMark() {
      return this.writeBufferHighWaterMark;
   }

   public int getWriteBufferLowWaterMark() {
      return this.writeBufferLowWaterMark;
   }

   public int getTlsCloseNotifyTimeoutMs() {
      return this.tlsCloseNotifyTimeoutMs;
   }

   public int getMaxInterimResponses() {
      return this.maxInterimResponses;
   }

   public Path getKeystorePath() {
      return this.keystorePath;
   }

   public String getKeystorePassword() {
      return this.keystorePassword;
   }

   public String getKeyPassword() {
      return this.keyPassword;
   }

   public String getAlias() {
      return this.alias;
   }

   public Path getCertPath() {
      return this.certPath;
   }

   public Path getKeyPath() {
      return this.keyPath;
   }

   public String getCn() {
      return this.cn;
   }

   public String getSan() {
      return this.san;
   }

   public int getCertDays() {
      return this.certDays;
   }

   public int getKeySize() {
      return this.keySize;
   }

   public boolean isExportPem() {
      return this.exportPem;
   }

   public boolean isHelp() {
      return this.help;
   }

   public static String helpText() {
      return """
            HTTPSAgentProxy - 配置文件驱动的 HTTPS 到 HTTP 反向代理器

            用法:
              java -jar HTTPSAgentProxy-1.1.jar [配置文件路径]

            未指定配置文件时默认读取当前目录的 config.properties；
            若文件不存在，会自动从 JAR 内置的默认模板生成 config.properties。
            命令行不再接受端口、后端、证书等业务参数；请修改配置文件。
              其他配置文件示例:
              java -jar HTTPSAgentProxy-1.1.jar D:/config/proxy.properties

            配置格式:
              UTF-8 编码的 Java properties 文件，使用 key=value，支持 # 注释行。
              未知配置项会直接报错；相对路径以配置文件所在目录为基准。

            基本配置:
              listen.host=0.0.0.0
              listen.port=8443
              listen.backlog=256
              target.host=127.0.0.1
              target.port=8080
              preserve.host=false
              rewrite.location=true
              verbose=false

            超时与资源限制:
              connect.timeout.ms=10000
              read.timeout.ms=60000
              client.idle.timeout.ms=60000
              header.timeout.ms=15000
              tls.handshake.timeout.ms=10000
              write.timeout.ms=60000
              max.header.bytes=65536
              max.connections=1024
              worker.threads=<默认 min(4, CPU核数)>
              boss.threads=1
              backend.max.connections=256
              backend.max.idle=64
              backend.idle.timeout.ms=30000
              backend.acquire.timeout.ms=10000
              backend.max.pending.acquires=1024
              shutdown.timeout.ms=30000
              max.interim.responses=10

            Netty 协议与缓冲配置:
              tls.protocols=TLSv1.3,TLSv1.2
              tls.close.notify.timeout.ms=1000
              http.max.chunk.bytes=16384
              write.buffer.high.water.mark=262144
              write.buffer.low.water.mark=131072

            网页伪装与安全入口:
              camouflage.enabled=false
              camouflage.web.root=web
              camouflage.entry.path=/secure-entry
              camouflage.entry.hosts=
              可选 Host 白名单，逗号分隔域名、IPv4 或 IPv6；留空不限制，匹配时忽略端口。
              未匹配 Host 的请求只进入静态伪装，不显示令牌入口，也不转发到主后端。
              camouflage.rewrite.js=false
              JS 重写默认关闭；启用后仅重写后端 JS 中的后端绝对地址，支持 gzip/deflate。
              camouflage.mode=entry
              entry 为默认安全入口模式；auth 为令牌认证模式。
              camouflage.auth.token=
              camouflage.auth.session.hours=12
              登录模式使用共享令牌和独立随机会话，登录后该访客的所有请求按原路径转发。
              登录令牌至少 8 个字符；登录模式不能与 camouflage.rewrite.js 同时启用。
              camouflage.static.mode=local
              camouflage.static.target.host=127.0.0.1
              camouflage.static.target.port=8081
              local 使用 web 目录；proxy 将认证前请求反向代理到独立的 HTTP 静态服务。
              静态上游不会使用主后端地址；登录页、状态页和退出操作仍由本程序处理。
              启用后仅安全入口及其下级路径访问后端；入口前缀在转发时移除。
              web.root 相对路径以配置文件所在目录为基准；认证前异常统一返回静态 404.html。
              404.html 不存在时回退到 index.html，仍无文件则使用不含环境信息的内置静态页面。
              请将入口修改为难以猜测的随机路径；安全入口不能替代后端登录认证。

            证书配置:
              keystore.path=certs/server.p12
              keystore.password=changeit
              key.password=
              keystore.type=
              cert.alias=
              cert.path=
              key.path=
              cert.cn=localhost
              cert.san=
              自动生成 SAN 默认仅包含 localhost、127.0.0.1、::1，不收集真实主机名或网卡 IP。
              远程访问需要严格主机名校验时，请通过 cert.cn / cert.san 显式配置实际访问域名或 IP。
              cert.days=3650
              cert.key.size=2048
              cert.regen=false
              cert.export.pem=true

            证书模式:
              1. 自动生成自签名证书：cert.path 和 key.path 留空；证书库不存在或 cert.regen=true 时生成。
              2. 导入现有证书库：cert.path 和 key.path 留空，keystore.path 指向现有 .p12/.pfx/.jks。
              3. 导入 PEM：同时配置 cert.path 和 key.path，支持 PKCS#8、PKCS#1、SEC1 EC 和加密私钥。
              4. keystore.type 留空时按扩展名识别；.jks 为 JKS，其余为 PKCS12。

            说明:
              - 支持 HTTP/1.1 Keep-Alive、流式转发、Chunked、gzip 透传、多 Set-Cookie 和 WebSocket。
              - 自动附加 X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host / X-Real-IP。
              - 停止服务按 Ctrl+C；默认等待进行中的请求 30 秒，超时后强制释放剩余连接。
            """;
   }
}
