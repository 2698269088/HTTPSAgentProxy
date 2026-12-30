package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.compression.JdkZlibDecoder;
import io.netty.handler.codec.compression.JdkZlibEncoder;
import io.netty.handler.codec.compression.ZlibWrapper;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.LastHttpContent;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import top.mcocet.rtc.config.ProxyConfig;

final class JsBackendUrlRewriter implements AutoCloseable {
   private static final byte[] EMPTY = new byte[0];
   private static final Set<String> JS_TYPES = Set.of(
         "application/javascript", "application/x-javascript", "text/javascript",
         "application/ecmascript", "text/ecmascript"
   );

   private final List<Rule> rules;
   private final EmbeddedChannel decoder;
   private final EmbeddedChannel encoder;
   private byte[] pending = EMPTY;
   private boolean closed;

   private JsBackendUrlRewriter(List<Rule> rules, ZlibWrapper compression) {
      this.rules = rules;
      this.decoder = compression == null ? null : new EmbeddedChannel(new JdkZlibDecoder(compression));
      this.encoder = compression == null ? null : new EmbeddedChannel(new JdkZlibEncoder(compression));
   }

   static JsBackendUrlRewriter create(ProxyConfig config, HttpRequest backendRequest, HttpResponse response,
                                      String originalHost, Channel frontend, boolean headOnly) {
      if (!config.isCamouflageRewriteJs() || headOnly || response.status().code() != 200
            || !isJavaScript(backendRequest, response)) {
         return null;
      }

      String contentEncoding = response.headers().get(HttpHeaderNames.CONTENT_ENCODING);
      String normalized = contentEncoding == null ? "" : contentEncoding.trim().toLowerCase(Locale.ROOT);
      ZlibWrapper compression;
      if (normalized.isEmpty() || normalized.equals("identity")) {
         compression = null;
      } else if (normalized.equals("gzip")) {
         compression = ZlibWrapper.GZIP;
      } else if (normalized.equals("deflate")) {
         compression = ZlibWrapper.ZLIB;
      } else {
         return null;
      }
      return new JsBackendUrlRewriter(buildRules(config, originalHost, frontend), compression);
   }

   HttpContent rewrite(HttpContent content) throws IOException {
      if (this.closed) {
         io.netty.util.ReferenceCountUtil.release(content);
         throw new IOException("JS 重写器已经关闭");
      }

      boolean last = content instanceof LastHttpContent;
      HttpHeaders trailers = last
            ? new io.netty.handler.codec.http.DefaultHttpHeaders().setAll(((LastHttpContent)content).trailingHeaders())
            : null;
      byte[] input;
      try {
         input = ByteBufUtil.getBytes(content.content(), content.content().readerIndex(), content.content().readableBytes());
      } finally {
         io.netty.util.ReferenceCountUtil.release(content);
      }

      try {
         ByteArrayOutputStream output = new ByteArrayOutputStream();
         this.process(input, last, output);
         byte[] bytes = output.toByteArray();
         if (!last && bytes.length == 0) {
            return null;
         }
         ByteBuf body = Unpooled.wrappedBuffer(bytes);
         return last ? new DefaultLastHttpContent(body, trailers) : new DefaultHttpContent(body);
      } catch (Exception e) {
         this.close();
         if (e instanceof IOException io) {
            throw io;
         }
         throw new IOException("后端 JavaScript 内容转换失败: " + e.getMessage(), e);
      }
   }

   private void process(byte[] input, boolean last, ByteArrayOutputStream output) throws IOException {
      if (this.decoder == null) {
         this.writeEncoded(this.rewritePlain(input, last), output);
         return;
      }

      if (input.length > 0) {
         this.decoder.writeInbound(Unpooled.wrappedBuffer(input));
         this.decoder.checkException();
      }
      this.drainDecoder(output);
      if (last) {
         this.decoder.close();
         this.decoder.checkException();
         this.drainDecoder(output);
         this.writeEncoded(this.rewritePlain(EMPTY, true), output);
         this.encoder.close();
         this.encoder.checkException();
         this.drainEncoder(output);
      }
   }

   private void drainDecoder(ByteArrayOutputStream output) throws IOException {
      ByteBuf decoded;
      while ((decoded = this.decoder.readInbound()) != null) {
         try {
            byte[] plain = ByteBufUtil.getBytes(decoded, decoded.readerIndex(), decoded.readableBytes());
            this.writeEncoded(this.rewritePlain(plain, false), output);
         } finally {
            decoded.release();
         }
      }
   }

   private void writeEncoded(byte[] plain, ByteArrayOutputStream output) throws IOException {
      if (plain.length == 0) {
         return;
      }
      if (this.encoder == null) {
         output.writeBytes(plain);
         return;
      }
      this.encoder.writeOutbound(Unpooled.wrappedBuffer(plain));
      this.encoder.checkException();
      this.drainEncoder(output);
   }

   private void drainEncoder(ByteArrayOutputStream output) {
      ByteBuf encoded;
      while ((encoded = this.encoder.readOutbound()) != null) {
         try {
            output.writeBytes(ByteBufUtil.getBytes(encoded, encoded.readerIndex(), encoded.readableBytes()));
         } finally {
            encoded.release();
         }
      }
   }

   private byte[] rewritePlain(byte[] input, boolean last) {
      if (input.length == 0 && !last) {
         return EMPTY;
      }
      byte[] combined = new byte[this.pending.length + input.length];
      System.arraycopy(this.pending, 0, combined, 0, this.pending.length);
      System.arraycopy(input, 0, combined, this.pending.length, input.length);

      ByteArrayOutputStream output = new ByteArrayOutputStream(combined.length);
      int cursor = 0;
      while (cursor < combined.length) {
         Rule match = this.findMatch(combined, cursor, last);
         if (match != null) {
            output.writeBytes(match.replacement());
            cursor += match.source().length;
            continue;
         }
         if (!last && this.isPotentialPrefix(combined, cursor)) {
            break;
         }
         output.write(combined[cursor]);
         cursor++;
      }

      this.pending = last ? EMPTY : Arrays.copyOfRange(combined, cursor, combined.length);
      return output.toByteArray();
   }

   private Rule findMatch(byte[] data, int offset, boolean last) {
      for (Rule rule : this.rules) {
         int end = offset + rule.source().length;
         if (end > data.length || !matchesIgnoreCase(data, offset, rule.source())) {
            continue;
         }
         if (end < data.length) {
            if (isUrlBoundary(data[end])) {
               return rule;
            }
         } else if (last) {
            return rule;
         }
      }
      return null;
   }

   private boolean isPotentialPrefix(byte[] data, int offset) {
      int remaining = data.length - offset;
      for (Rule rule : this.rules) {
         if (remaining <= rule.source().length && matchesPrefixIgnoreCase(data, offset, rule.source())) {
            return true;
         }
      }
      return false;
   }

   private static boolean matchesIgnoreCase(byte[] data, int offset, byte[] expected) {
      if (offset + expected.length > data.length) {
         return false;
      }
      return matchesPrefixIgnoreCase(data, offset, expected);
   }

   private static boolean matchesPrefixIgnoreCase(byte[] data, int offset, byte[] expected) {
      int length = Math.min(expected.length, data.length - offset);
      for (int i = 0; i < length; i++) {
         if (lowerAscii(data[offset + i]) != lowerAscii(expected[i])) {
            return false;
         }
      }
      return true;
   }

   private static int lowerAscii(byte value) {
      int c = value & 0xFF;
      return c >= 'A' && c <= 'Z' ? c + 32 : c;
   }

   private static boolean isUrlBoundary(byte value) {
      int c = value & 0xFF;
      return c == '/' || c == '?' || c == '#' || c == '"' || c == '\'' || c == '`'
            || c == '<' || c == '>' || c == '(' || c == ')' || c == '[' || c == ']'
            || c == '{' || c == '}' || c == ',' || c == ';' || Character.isWhitespace(c);
   }

   private static boolean isJavaScript(HttpRequest backendRequest, HttpResponse response) {
      String contentType = response.headers().get(HttpHeaderNames.CONTENT_TYPE);
      if (contentType != null && !contentType.isBlank()) {
         String normalized = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
         return JS_TYPES.contains(normalized);
      }
      String uri = backendRequest.uri();
      int query = uri.indexOf('?');
      String path = query >= 0 ? uri.substring(0, query) : uri;
      return path.toLowerCase(Locale.ROOT).endsWith(".js");
   }

   private static List<Rule> buildRules(ProxyConfig config, String originalHost, Channel frontend) {
      String externalAuthority = originalHost != null && !originalHost.isBlank()
            ? originalHost
            : ProxyConfig.formatHost(config.getListenHost()) + ":" + localPort(frontend);
      Set<String> backendAuthorities = new LinkedHashSet<>();
      String targetHost = ProxyConfig.formatHost(config.getTargetHost());
      backendAuthorities.add(targetHost + ":" + config.getTargetPort());
      if (config.getTargetPort() == 80) {
         backendAuthorities.add(targetHost);
      }
      if (config.getTargetHost().equalsIgnoreCase("localhost")
            || config.getTargetHost().equals("127.0.0.1") || config.getTargetHost().equals("::1")) {
         backendAuthorities.add("localhost:" + config.getTargetPort());
         backendAuthorities.add("127.0.0.1:" + config.getTargetPort());
         backendAuthorities.add("[::1]:" + config.getTargetPort());
         if (config.getTargetPort() == 80) {
            backendAuthorities.add("localhost");
            backendAuthorities.add("127.0.0.1");
            backendAuthorities.add("[::1]");
         }
      }

      List<Rule> rules = new ArrayList<>();
      for (String scheme : List.of("http", "https", "ws", "wss")) {
         boolean websocket = scheme.startsWith("ws");
         String outputScheme = websocket ? "wss" : "https";
         for (String authority : backendAuthorities) {
            byte[] source = (scheme + "://" + authority).getBytes(StandardCharsets.US_ASCII);
            byte[] replacement = (outputScheme + "://" + externalAuthority + config.getCamouflageEntryPath())
                  .getBytes(StandardCharsets.UTF_8);
            rules.add(new Rule(source, replacement));
         }
      }
      rules.sort(Comparator.comparingInt((Rule rule) -> rule.source().length).reversed());
      return rules;
   }

   private static int localPort(Channel channel) {
      SocketAddress address = channel.localAddress();
      return address instanceof InetSocketAddress inet ? inet.getPort() : 0;
   }

   @Override
   public void close() {
      if (this.closed) {
         return;
      }
      this.closed = true;
      if (this.decoder != null) {
         this.decoder.finishAndReleaseAll();
      }
      if (this.encoder != null) {
         this.encoder.finishAndReleaseAll();
      }
      this.pending = EMPTY;
   }

   private record Rule(byte[] source, byte[] replacement) {
   }

}
