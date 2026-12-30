package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.DefaultHttpResponse;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.util.ReferenceCountUtil;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.InflaterInputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.mcocet.rtc.config.ProxyConfig;

import static org.junit.jupiter.api.Assertions.*;

class JsBackendUrlRewriterTest {
    @TempDir
    Path tempDir;

    private Path configFile;

    @BeforeEach
    void setUp() throws Exception {
        configFile = tempDir.resolve("proxy.properties");
        writeConfig(8080, true);
    }

    @Test
    void rewritesOnlyBackendOriginsAtEveryChunkBoundary() throws Exception {
        String input = "const a=\"http://127.0.0.1:8080/api/users?x=1\";"
                + "const b=\"wss://localhost:8080/ws\";"
                + "const c=\"https://cdn.example.com/lib.js\";"
                + "const d=\"http://127.0.0.1:8080.evil.example/x\";"
                + "const e=\"http://127.0.0.1:8081/x\";";
        String expected = "const a=\"https://panel.example:9443/secret/api/users?x=1\";"
                + "const b=\"wss://panel.example:9443/secret/ws\";"
                + "const c=\"https://cdn.example.com/lib.js\";"
                + "const d=\"http://127.0.0.1:8080.evil.example/x\";"
                + "const e=\"http://127.0.0.1:8081/x\";";

        for (int chunkSize : new int[]{1, 2, 3, 7, 31, input.getBytes(StandardCharsets.UTF_8).length}) {
            assertEquals(expected, rewrite(input, chunkSize, null, "panel.example:9443"));
        }
    }

    @Test
    void inheritsDefaultAccessPortAndMatchesDefaultBackendPort() throws Exception {
        assertEquals("fetch(\"https://panel.example/secret/api\")",
                rewrite("fetch(\"https://127.0.0.1:8080/api\")", 5, null, "panel.example"));

        writeConfig(80, true);
        assertEquals("fetch(\"https://panel.example/secret/api\")",
                rewrite("fetch(\"http://127.0.0.1/api\")", 4, null, "panel.example"));
    }

    @Test
    void gzipAndDeflateStreamsRoundTripAcrossSmallChunks() throws Exception {
        String input = "const url = \"http://127.0.0.1:8080/chunked/api?q=1\";";
        String expected = "const url = \"https://panel.example:9443/secret/chunked/api?q=1\";";
        for (String encoding : new String[]{"gzip", "deflate"}) {
            byte[] compressed = compress(input.getBytes(StandardCharsets.UTF_8), encoding);
            byte[] rewritten = rewriteBytes(compressed, 3, encoding, "panel.example:9443");
            assertEquals(expected, new String(decompress(rewritten, encoding), StandardCharsets.UTF_8), encoding);
        }
    }

    @Test
    void skipsIneligibleResponses() throws Exception {
        assertNull(create(HttpResponseStatus.PARTIAL_CONTENT, "application/javascript", null, false));
        assertNull(create(HttpResponseStatus.OK, "application/octet-stream", null, false));
        assertNull(create(HttpResponseStatus.OK, "application/javascript", "br", false));
        assertNull(create(HttpResponseStatus.OK, "application/javascript", null, true));
        assertNotNull(create(HttpResponseStatus.OK, "application/javascript", "identity", false));
        assertNotNull(create(HttpResponseStatus.OK, null, null, false));

        writeConfig(8080, false);
        assertNull(create(HttpResponseStatus.OK, "application/javascript", null, false));
    }

    private JsBackendUrlRewriter create(HttpResponseStatus status, String contentType, String encoding,
                                        boolean headOnly) throws Exception {
        ProxyConfig config = ProxyConfig.load(configFile);
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/app.js");
        HttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, status);
        if (contentType != null) {
            response.headers().set(HttpHeaderNames.CONTENT_TYPE, contentType);
        }
        if (encoding != null) {
            response.headers().set(HttpHeaderNames.CONTENT_ENCODING, encoding);
        }
        return JsBackendUrlRewriter.create(config, request, response, "panel.example:9443", new EmbeddedChannel(), headOnly);
    }

    private String rewrite(String input, int chunkSize, String encoding, String host) throws Exception {
        byte[] bytes = rewriteBytes(input.getBytes(StandardCharsets.UTF_8), chunkSize, encoding, host);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private byte[] rewriteBytes(byte[] input, int chunkSize, String encoding, String host) throws Exception {
        ProxyConfig config = ProxyConfig.load(configFile);
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/app.js");
        HttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/javascript");
        if (encoding != null) {
            response.headers().set(HttpHeaderNames.CONTENT_ENCODING, encoding);
        }
        EmbeddedChannel frontend = new EmbeddedChannel();
        JsBackendUrlRewriter rewriter = JsBackendUrlRewriter.create(config, request, response, host, frontend, false);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            int offset = 0;
            while (offset < input.length) {
                int end = Math.min(input.length, offset + chunkSize);
                byte[] chunk = new byte[end - offset];
                System.arraycopy(input, offset, chunk, 0, chunk.length);
                boolean last = end == input.length;
                HttpContent content = last ? new DefaultLastHttpContent(Unpooled.wrappedBuffer(chunk))
                        : new DefaultHttpContent(Unpooled.wrappedBuffer(chunk));
                append(output, rewriter.rewrite(content));
                offset = end;
            }
            if (input.length == 0) {
                append(output, rewriter.rewrite(LastHttpContent.EMPTY_LAST_CONTENT));
            }
            return output.toByteArray();
        } finally {
            rewriter.close();
            frontend.finishAndReleaseAll();
        }
    }

    private static void append(ByteArrayOutputStream output, HttpContent content) {
        if (content == null) {
            return;
        }
        try {
            output.writeBytes(io.netty.buffer.ByteBufUtil.getBytes(content.content(), content.content().readerIndex(), content.content().readableBytes()));
        } finally {
            ReferenceCountUtil.release(content);
        }
    }

    private void writeConfig(int targetPort, boolean rewrite) throws Exception {
        Files.writeString(configFile, "target.host=127.0.0.1\ntarget.port=" + targetPort + "\n"
                + "camouflage.enabled=true\ncamouflage.entry.path=/secret\ncamouflage.rewrite.js=" + rewrite + "\n");
    }

    private static byte[] compress(byte[] input, String encoding) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (var stream = encoding.equals("gzip") ? new GZIPOutputStream(output) : new DeflaterOutputStream(output)) {
            stream.write(input);
        }
        return output.toByteArray();
    }

    private static byte[] decompress(byte[] input, String encoding) throws Exception {
        try (var stream = encoding.equals("gzip")
                ? new GZIPInputStream(new ByteArrayInputStream(input))
                : new InflaterInputStream(new ByteArrayInputStream(input))) {
            return stream.readAllBytes();
        }
    }
}
