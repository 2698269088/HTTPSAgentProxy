package top.mcocet.rtc;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.CopyOption;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import javax.net.ssl.SSLContext;
import top.mcocet.rtc.cert.CertificateManager;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.proxy.HttpsReverseProxy;

public class Main {
   private static final Path DEFAULT_CONFIG_PATH = Paths.get("config.properties");
   private static final String DEFAULT_CONFIG_RESOURCE = "/config.properties";

   public static void main(String[] args) {
      if (args.length != 1 || !"-h".equals(args[0]) && !"--help".equals(args[0])) {
         if (args.length > 1) {
            System.err.println("用法错误: 最多只能指定一个配置文件路径。");
            System.err.println("用法: java -jar HTTPSAgentProxy-1.0.0.jar [配置文件路径]");
            System.err.println("未指定时默认读取当前目录的 config.properties（不存在则从内置模板生成）。");
            System.exit(2);
         } else if (args.length == 1 && args[0].startsWith("-")) {
            System.err.println("未知选项: " + args[0] + "（本程序仅接受配置文件路径或 --help）");
            System.exit(2);
         } else {
            Path configPath = args.length == 0 ? DEFAULT_CONFIG_PATH : Paths.get(args[0]);
            if (args.length == 0 && !Files.exists(configPath, new LinkOption[0])) {
               try {
                  exportDefaultConfig(configPath);
               } catch (IOException e) {
                  System.err.println("生成默认配置文件失败: " + e.getMessage());
                  System.exit(1);
                  return;
               }
            }

            ProxyConfig cfg;
            try {
               cfg = ProxyConfig.load(configPath);
            } catch (IOException e) {
               System.err.println("读取配置文件失败: " + e.getMessage());
               System.err.println("请在当前目录提供 config.properties，或将配置文件路径作为参数传入。");
               System.exit(1);
               return;
            } catch (IllegalArgumentException e) {
               PrintStream var10000 = System.err;
               Path var10001 = configPath.toAbsolutePath().normalize();
               var10000.println("配置文件错误 (" + var10001 + "): " + e.getMessage());
               System.err.println("使用 --help 查看支持的配置项说明。");
               System.exit(2);
               return;
            }

            SSLContext sslContext;
            try {
               sslContext = (new CertificateManager()).createSslContext(cfg);
            } catch (IOException | GeneralSecurityException e) {
               System.err.println("证书初始化失败: " + ((Exception)e).getMessage());
               if (cfg.isVerbose()) {
                  ((Exception)e).printStackTrace(System.err);
               }

               System.exit(1);
               return;
            }

            HttpsReverseProxy proxy = new HttpsReverseProxy(cfg, sslContext);

            try {
               proxy.start();
            } catch (IOException e) {
               System.err.println("启动失败: " + e.getMessage());
               System.err.println("请检查配置文件中的 listen.host、listen.port 是否正确，以及端口是否被占用。");
               if (cfg.isVerbose()) {
                  e.printStackTrace(System.err);
               }

               System.exit(1);
               return;
            }

            printStartupBanner(cfg, configPath);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
               System.out.println("\n正在停止 HTTPS 代理...");
               proxy.stop();

               try {
                  proxy.awaitTermination();
               } catch (InterruptedException var2) {
                  Thread.currentThread().interrupt();
                  proxy.stopNow();
               }

            }, "proxy-shutdown-hook"));

            try {
               proxy.awaitTermination();
            } catch (InterruptedException var6) {
               Thread.currentThread().interrupt();
               proxy.stopNow();
            }

         }
      } else {
         System.out.print(ProxyConfig.helpText());
      }
   }

   private static void exportDefaultConfig(Path target) throws IOException {
      Path absolute = target.toAbsolutePath().normalize();
      InputStream in = Main.class.getResourceAsStream("/config.properties");

      label50: {
         try {
            if (in == null) {
               throw new IOException("JAR 中缺少默认配置模板: /config.properties");
            }

            Path parent = absolute.getParent();
            if (parent != null) {
               Files.createDirectories(parent);
            }

            try {
               Files.copy(in, absolute, new CopyOption[0]);
               break label50;
            } catch (FileAlreadyExistsException var6) {
            }
         } catch (Throwable var7) {
            if (in != null) {
               try {
                  in.close();
               } catch (Throwable var5) {
                  var7.addSuppressed(var5);
               }
            }

            throw var7;
         }

         if (in != null) {
            in.close();
         }

         return;
      }

      if (in != null) {
         in.close();
      }

      System.out.println("未找到配置文件，已从内置模板生成: " + absolute);
   }

   private static void printStartupBanner(ProxyConfig cfg, Path configPath) {
      String var10000;
      switch (cfg.getListenHost()) {
         case "0.0.0.0":
         case "::":
         case "[::]":
            var10000 = "localhost";
            break;
         default:
            var10000 = ProxyConfig.formatHost(cfg.getListenHost());
      }

      String listenDisplayHost = var10000;
      int port = cfg.getListenPort();
      System.out.println();
      System.out.println("==================================================================");
      System.out.println(" HTTPSAgentProxy 已启动");
      System.out.println("   配置文件       : " + configPath.toAbsolutePath().normalize());
      System.out.println("   HTTPS 访问入口 : https://" + listenDisplayHost + ":" + port + "/");
      System.out.println("   转发后端地址   : http://" + cfg.backendAuthority() + "/");
      System.out.println("==================================================================");
      if (!cfg.isPemMode()) {
         Path pemCert = cfg.exportedCertPemPath();
         if (Files.exists(pemCert, new LinkOption[0])) {
            System.out.println(" 自签名证书提示: 若浏览器提示“不受信任的连接”，可将证书文件");
            System.out.println("   " + pemCert);
            System.out.println(" 导入操作系统“受信任的根证书颁发机构”，或使用 curl -k 跳过校验。");
         }
      }

      System.out.println(" 按 Ctrl+C 停止代理");
      System.out.println();
   }
}
