package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.Unpooled;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import top.mcocet.rtc.config.ProxyConfig;

final class StaticSiteService {
   static final String SERVER_TOKEN = "nginx/1.31.11";
   private static final int MAX_ERROR_PAGE_BYTES = 1024 * 1024;
   private static final DateTimeFormatter HTTP_DATE =
         DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC);

   private final ProxyConfig config;

   StaticSiteService(ProxyConfig config) {
      this.config = config;
   }

   static String httpDate(long epochMillis) {
      return HTTP_DATE.format(Instant.ofEpochMilli(epochMillis));
   }

   static String nowHttpDate() {
      return httpDate(System.currentTimeMillis());
   }

   static String nginxReason(int status) {
      return switch (status) {
         case 301 -> "Moved Permanently";
         case 400 -> "Bad Request";
         case 403 -> "Forbidden";
         case 404 -> "Not Found";
         case 405 -> "Not Allowed";
         case 408 -> "Request Time-out";
         case 413 -> "Request Entity Too Large";
         case 414 -> "Request-URI Too Large";
         case 416 -> "Requested Range Not Satisfiable";
         case 431 -> "Request Header Fields Too Large";
         case 500 -> "Internal Server Error";
         case 505 -> "HTTP Version Not Supported";
         default -> HttpResponseStatus.valueOf(status).reasonPhrase();
      };
   }

   static byte[] builtinPage(int status, String reason) {
      String title = status + " " + reason;
      String html = "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title
            + "</h1></center>\r\n<hr><center>" + SERVER_TOKEN + "</center>\r\n</body>\r\n</html>\r\n";
      return html.getBytes(StandardCharsets.UTF_8);
   }

   FullHttpResponse errorPage(int status, String reason, boolean headOnly) {
      byte[] body = status == 404 ? this.notFoundPage() : builtinPage(status, reason);
      FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
            new HttpResponseStatus(status, reason), headOnly ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(body));
      response.headers().set("Server", SERVER_TOKEN);
      response.headers().set("Date", nowHttpDate());
      response.headers().set("Content-Type", "text/html");
      response.headers().set("Content-Length", body.length);
      return response;
   }

   FullHttpResponse errorPage(HttpResponseStatus status, boolean headOnly) {
      return this.errorPage(status.code(), nginxReason(status.code()), headOnly);
   }

   FullHttpResponse notFound(boolean headOnly) {
      return this.errorPage(404, "Not Found", headOnly);
   }

   private byte[] notFoundPage() {
      try {
         Path root = this.config.getCamouflageWebRoot().toAbsolutePath().normalize();
         Path realRoot = root.toRealPath();
         Path file = root.resolve("404.html").normalize();
         if (!file.startsWith(root)) {
            return builtinPage(404, "Not Found");
         }
         Path realFile = file.toRealPath();
         if (!realFile.startsWith(realRoot) || !Files.isRegularFile(realFile)
               || Files.size(realFile) > MAX_ERROR_PAGE_BYTES) {
            return builtinPage(404, "Not Found");
         }
         return Files.readAllBytes(realFile);
      } catch (IOException | RuntimeException ignored) {
         return builtinPage(404, "Not Found");
      }
   }
}
