package top.mcocet.rtc.proxy;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.mcocet.rtc.cert.CertificateManager;
import top.mcocet.rtc.config.ProxyConfig;
import top.mcocet.rtc.http.Header;
import top.mcocet.rtc.http.HttpCodec;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.InflaterInputStream;

import static org.junit.jupiter.api.Assertions.*;

class HttpsReverseProxyIntegrationTest {

    private static final byte[] LARGE_DATA = new byte[1024 * 1024];

    static {
        for (int i = 0; i < LARGE_DATA.length; i++) {
            LARGE_DATA[i] = (byte) (i * 31 + 7);
        }
    }

    @TempDir
    Path tempDir;

    private HttpServer httpServer;
    private ExecutorService httpExecutor;
    private int backendPort;
    private final List<AutoCloseable> cleanups = new ArrayList<>();
    private int ksSeq = 1;

    private final AtomicInteger mainRootHits = new AtomicInteger();

    private record StaticServerHandle(HttpServer server, AtomicInteger hits) {
        int port() {
            return server.getAddress().getPort();
        }
    }

    private record ProxyHandle(ProxyConfig config, HttpsReverseProxy proxy) {
        int port() {
            return proxy.getBoundPort();
        }
    }

    private record HttpResult(int status, Map<String, List<String>> headers, byte[] body) {
        String bodyText() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private record RawResponse(String statusLine, int status, List<Header> headers, byte[] body) {
        String bodyText() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    @BeforeEach
    void startBackend() throws Exception {
        httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpExecutor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "test-http-backend");
            t.setDaemon(true);
            return t;
        });
        httpServer.setExecutor(httpExecutor);

        httpServer.createContext("/echo", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            String text = "method=" + exchange.getRequestMethod() + "\n"
                    + "path=" + exchange.getRequestURI().getRawPath() + "\n"
                    + "query=" + exchange.getRequestURI().getRawQuery() + "\n"
                    + "host=" + exchange.getRequestHeaders().getFirst("Host") + "\n"
                    + "xfp=" + exchange.getRequestHeaders().getFirst("X-Forwarded-Proto") + "\n"
                    + "xff=" + exchange.getRequestHeaders().getFirst("X-Forwarded-For") + "\n"
                    + "xfh=" + exchange.getRequestHeaders().getFirst("X-Forwarded-Host") + "\n"
                    + "xfPrefix=" + exchange.getRequestHeaders().getFirst("X-Forwarded-Prefix") + "\n"
                    + "bodyLen=" + body.length + "\n"
                    + "sha256=" + HexFormat.of().formatHex(sha256(body)) + "\n";
            byte[] out = text.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });

        httpServer.createContext("/cookies", exchange -> {
            exchange.getResponseHeaders().add("Set-Cookie", "a=1; Path=/");
            exchange.getResponseHeaders().add("Set-Cookie", "b=2; Path=/");
            byte[] out = "cookies".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(201, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });

        httpServer.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().set("Location", "http://127.0.0.1:" + backendPort() + "/moved");
            exchange.getResponseHeaders().set("Location-External", "http://other.example.com/x");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });

        httpServer.createContext("/large", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
            if ("HEAD".equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Content-Length", String.valueOf(LARGE_DATA.length));
                exchange.sendResponseHeaders(200, -1);
            } else {
                exchange.sendResponseHeaders(200, LARGE_DATA.length);
                exchange.getResponseBody().write(LARGE_DATA);
            }
            exchange.close();
        });

        httpServer.createContext("/stream", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            out.write("part1-".getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.write("part2-".getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.write("part3".getBytes(StandardCharsets.UTF_8));
            out.flush();
            exchange.close();
        });

        httpServer.createContext("/js", exchange -> sendBackendJs(exchange, null, 200, "application/javascript"));
        httpServer.createContext("/js-gzip", exchange -> sendBackendJs(exchange, "gzip", 200, "application/javascript"));
        httpServer.createContext("/js-deflate", exchange -> sendBackendJs(exchange, "deflate", 200, "application/javascript"));
        httpServer.createContext("/js-partial", exchange -> sendBackendJs(exchange, null, 206, "application/javascript"));
        httpServer.createContext("/js-binary", exchange -> sendBackendJs(exchange, null, 200, "application/octet-stream"));
        httpServer.createContext("/js-chunked", exchange -> {
            byte[] body = backendJs();
            exchange.getResponseHeaders().set("Content-Type", "application/javascript");
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            out.write(body, 0, 17);
            out.flush();
            out.write(body, 17, body.length - 17);
            out.flush();
            exchange.close();
        });

        httpServer.createContext("/redirect-root", exchange -> {
            exchange.getResponseHeaders().set("Location", "/login?next=%2F");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });

        httpServer.createContext("/", exchange -> {
            mainRootHits.incrementAndGet();
            byte[] out = ("backend-root\npath=" + exchange.getRequestURI().getRawPath() + "\n").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });

        httpServer.start();
        backendPort = httpServer.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        for (int i = cleanups.size() - 1; i >= 0; i--) {
            try {
                cleanups.get(i).close();
            } catch (Exception ignored) {
            }
        }
        cleanups.clear();
        if (httpServer != null) {
            httpServer.stop(0);
        }
        if (httpExecutor != null) {
            httpExecutor.shutdownNow();
        }
    }

    private int backendPort() {
        return httpServer.getAddress().getPort();
    }

    private ProxyHandle startProxy(String... extraArgs) throws Exception {
        Path ksDir = tempDir.resolve("ks-" + (ksSeq++));
        List<String> args = new ArrayList<>(List.of(
                "--listen-host", "127.0.0.1",
                "--listen-port", "0",
                "-t", "127.0.0.1:" + backendPort,
                "--keystore", ksDir.resolve("server.p12").toString()
        ));
        args.addAll(List.of(extraArgs));
        return startProxyRaw(args.toArray(new String[0]));
    }

    private ProxyHandle startProxyRaw(String... fullArgs) throws Exception {
        return startProxyConfig(ProxyConfig.parse(fullArgs));
    }

    private ProxyHandle startProxyConfig(ProxyConfig cfg) throws Exception {
        SSLContext ctx = new CertificateManager().createSslContext(cfg);
        HttpsReverseProxy proxy = new HttpsReverseProxy(cfg, ctx);
        proxy.start();
        cleanups.add(proxy::stop);
        return new ProxyHandle(cfg, proxy);
    }

    private ProxyHandle startCamouflageProxy() throws Exception {
        return startCamouflageProxy(backendPort, false);
    }

    private ProxyHandle startCamouflageProxy(int targetPort) throws Exception {
        return startCamouflageProxy(targetPort, false);
    }

    private ProxyHandle startCamouflageProxy(boolean rewriteJs) throws Exception {
        return startCamouflageProxy(backendPort, rewriteJs);
    }

    private ProxyHandle startCamouflageProxy(int targetPort, boolean rewriteJs) throws Exception {
        return startCamouflageProxy(targetPort, rewriteJs, false);
    }

    private ProxyHandle startAuthProxy() throws Exception {
        return startAuthProxy(backendPort);
    }

    private ProxyHandle startAuthProxy(int targetPort) throws Exception {
        return startCamouflageProxy(targetPort, false, true);
    }

    private ProxyHandle startStaticProxyCamouflageProxy(int staticTargetPort, boolean authMode) throws Exception {
        return startCamouflageProxy(backendPort, false, authMode, true, staticTargetPort);
    }

    private ProxyHandle startCamouflageProxy(int targetPort, boolean rewriteJs, boolean authMode) throws Exception {
        return startCamouflageProxy(targetPort, rewriteJs, authMode, false, 8081);
    }

    private ProxyHandle startCamouflageProxy(int targetPort, boolean rewriteJs, boolean authMode,
            boolean staticProxy, int staticTargetPort, String... extraConfig) throws Exception {
        Path configDir = tempDir.resolve("camouflage-" + (ksSeq++));
        Path web = configDir.resolve("web");
        Files.createDirectories(web.resolve("assets"));
        Files.createDirectories(web.resolve("docs"));
        Files.createDirectories(web.resolve("empty"));
        Files.writeString(web.resolve("index.html"), "camouflage-home", StandardCharsets.UTF_8);
        Files.writeString(web.resolve("404.html"), "ordinary-not-found", StandardCharsets.UTF_8);
        Files.writeString(web.resolve("assets/app.js"), "console.log('ok');", StandardCharsets.UTF_8);
        Files.writeString(web.resolve("docs/index.html"), "docs-home", StandardCharsets.UTF_8);
        Files.writeString(configDir.resolve("outside-secret.txt"), "must-not-be-served", StandardCharsets.UTF_8);

        Path config = configDir.resolve("proxy.properties");
        String additionalConfig = extraConfig.length == 0 ? "" : String.join("\n", extraConfig) + "\n";
        Files.writeString(config, "listen.host=127.0.0.1\n"
                + "listen.port=0\n"
                + "target.host=127.0.0.1\n"
                + "target.port=" + targetPort + "\n"
                + "keystore.path=certs/server.p12\n"
                + "camouflage.enabled=true\n"
                + "camouflage.web.root=web\n"
                + "camouflage.entry.path=/panel-secret-7f3a\n"
                + "camouflage.rewrite.js=" + rewriteJs + "\n"
                + "camouflage.mode=" + (authMode ? "auth" : "entry") + "\n"
                + (authMode ? "camouflage.auth.token=shared-token-123456\ncamouflage.auth.session.hours=12\n" : "")
                + (staticProxy ? "camouflage.static.mode=proxy\ncamouflage.static.target.host=127.0.0.1\n"
                        + "camouflage.static.target.port=" + staticTargetPort + "\n" : "")
                + additionalConfig,
                StandardCharsets.UTF_8);
        return startProxyConfig(ProxyConfig.load(config));
    }

    private StaticServerHandle startStaticUpstream() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService executor = Executors.newCachedThreadPool(r -> {
            Thread thread = new Thread(r, "test-static-upstream");
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(executor);
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            String path = exchange.getRequestURI().getRawPath();
            byte[] requestBody = exchange.getRequestBody().readAllBytes();
            if (path.equals("/large")) {
                exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
                if (exchange.getRequestMethod().equals("HEAD")) {
                    exchange.getResponseHeaders().set("Content-Length", String.valueOf(LARGE_DATA.length));
                    exchange.sendResponseHeaders(200, -1);
                } else {
                    exchange.sendResponseHeaders(200, LARGE_DATA.length);
                    exchange.getResponseBody().write(LARGE_DATA);
                }
            } else if (path.equals("/stream")) {
                exchange.sendResponseHeaders(200, 0);
                OutputStream output = exchange.getResponseBody();
                output.write("static-part1-".getBytes(StandardCharsets.UTF_8));
                output.flush();
                output.write("static-part2".getBytes(StandardCharsets.UTF_8));
            } else if (path.equals("/gzip")) {
                byte[] body = compressTestData("static-gzip".getBytes(StandardCharsets.UTF_8), "gzip");
                exchange.getResponseHeaders().set("Content-Encoding", "gzip");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            } else if (path.equals("/redirect")) {
                exchange.getResponseHeaders().set("Location", "http://127.0.0.1:" + server.getAddress().getPort() + "/moved");
                exchange.sendResponseHeaders(302, -1);
            } else if (path.equals("/range")) {
                exchange.getResponseHeaders().set("ETag", "\"static-etag\"");
                if ("bytes=2-5".equals(exchange.getRequestHeaders().getFirst("Range"))) {
                    byte[] body = "2345".getBytes(StandardCharsets.US_ASCII);
                    exchange.getResponseHeaders().set("Content-Range", "bytes 2-5/10");
                    exchange.sendResponseHeaders(206, body.length);
                    exchange.getResponseBody().write(body);
                } else {
                    byte[] body = "0123456789".getBytes(StandardCharsets.US_ASCII);
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            } else if (path.equals("/conditional")) {
                exchange.getResponseHeaders().set("ETag", "\"static-etag\"");
                if ("\"static-etag\"".equals(exchange.getRequestHeaders().getFirst("If-None-Match"))) {
                    exchange.sendResponseHeaders(304, -1);
                } else {
                    byte[] body = "etag-body".getBytes(StandardCharsets.US_ASCII);
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            } else {
                byte[] body = ("static-upstream\npath=" + path
                        + "\nquery=" + exchange.getRequestURI().getRawQuery()
                        + "\nhost=" + exchange.getRequestHeaders().getFirst("Host")
                        + "\nmethod=" + exchange.getRequestMethod()
                        + "\nbodyLen=" + requestBody.length + "\n").getBytes(StandardCharsets.UTF_8);
                if (exchange.getRequestMethod().equals("HEAD")) {
                    exchange.getResponseHeaders().set("Content-Length", String.valueOf(body.length));
                    exchange.sendResponseHeaders(200, -1);
                } else {
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            }
            exchange.close();
        });
        server.start();
        cleanups.add(() -> {
            server.stop(0);
            executor.shutdownNow();
        });
        return new StaticServerHandle(server, hits);
    }

    @Test
    void httpsGetPostForwardHeadersAndSanVerification() throws Exception {
        ProxyHandle h = startProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        // 使用 HttpsURLConnection 默认严格主机名校验 + 信任自签名 .crt（验证 IP SAN 127.0.0.1 与证书有效性）
        HttpResult get = httpsRequest(trust, base + "/echo?a=1&b=%E4%B8%AD", "GET", null);
        assertEquals(200, get.status(), get.bodyText());
        assertTrue(get.bodyText().contains("method=GET"));
        assertTrue(get.bodyText().contains("path=/echo"));
        assertTrue(get.bodyText().contains("query=a=1&b=%E4%B8%AD"));
        assertTrue(get.bodyText().contains("host=127.0.0.1:" + backendPort));
        assertTrue(get.bodyText().contains("xfp=https"));
        assertTrue(get.bodyText().contains("xff=127.0.0.1"));

        byte[] big = new byte[200_000];
        new SecureRandom().nextBytes(big);
        HttpResult post = httpsRequest(trust, base + "/echo", "POST", big);
        assertEquals(200, post.status());
        assertTrue(post.bodyText().contains("bodyLen=" + big.length));
        assertTrue(post.bodyText().contains("sha256=" + HexFormat.of().formatHex(sha256(big))));
    }

    @Test
    void localhostHostnameVerificationPassesWithDefaultVerifier() throws Exception {
        ProxyHandle h = startProxy("--cn", "localhost");
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        HttpURLConnection conn = (HttpURLConnection) URI.create("https://localhost:" + h.port() + "/echo").toURL().openConnection();
        HttpsURLConnection https = (HttpsURLConnection) conn;
        https.setSSLSocketFactory(trust.getSocketFactory());
        https.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());
        https.setConnectTimeout(10_000);
        https.setReadTimeout(10_000);
        try {
            assertEquals(200, https.getResponseCode());
        } finally {
            https.disconnect();
        }
    }

    @Test
    void preserveHostOptionControlsHostHeader() throws Exception {
        ProxyHandle def = startProxy();
        SSLContext trustDef = clientContextTrusting(def.config().exportedCertPemPath());
        RawResponse r1 = rawRoundTrip(trustDef, def.port(),
                "GET /echo HTTP/1.1\r\nHost: custom.example.com:8443\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, r1.status());
        assertTrue(r1.bodyText().contains("host=127.0.0.1:" + backendPort), r1.bodyText());
        assertTrue(r1.bodyText().contains("xfh=custom.example.com:8443"), r1.bodyText());

        ProxyHandle preserve = startProxy("--preserve-host");
        SSLContext trustP = clientContextTrusting(preserve.config().exportedCertPemPath());
        RawResponse r2 = rawRoundTrip(trustP, preserve.port(),
                "GET /echo HTTP/1.1\r\nHost: custom.example.com:8443\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, r2.status());
        assertTrue(r2.bodyText().contains("host=custom.example.com:8443"), r2.bodyText());
    }

    @Test
    void cookiesRedirectAndLocationRewrite() throws Exception {
        ProxyHandle h = startProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        HttpResult cookies = httpsRequest(trust, base + "/cookies", "GET", null);
        assertEquals(201, cookies.status());
        List<String> setCookies = headerValues(cookies.headers(), "Set-Cookie");
        assertEquals(2, setCookies.size(), "多个 Set-Cookie 不应被合并或丢弃: " + setCookies);
        assertTrue(setCookies.contains("a=1; Path=/"));
        assertTrue(setCookies.contains("b=2; Path=/"));

        HttpResult redirect = httpsRequest(trust, base + "/redirect", "GET", null);
        assertEquals(302, redirect.status());
        List<String> locations = headerValues(redirect.headers(), "Location");
        assertEquals(List.of("https://127.0.0.1:" + h.port() + "/moved"), locations,
                "后端 http:// 重定向应改写为 https:// 代理入口");

        ProxyHandle noRewrite = startProxy("--no-rewrite-location");
        SSLContext trustNr = clientContextTrusting(noRewrite.config().exportedCertPemPath());
        HttpResult redirectRaw = httpsRequest(trustNr, "https://127.0.0.1:" + noRewrite.port() + "/redirect", "GET", null);
        assertEquals(List.of("http://127.0.0.1:" + backendPort + "/moved"), headerValues(redirectRaw.headers(), "Location"));
    }

    @Test
    void largeBinaryStreamHeadAndHttp10Compatibility() throws Exception {
        ProxyHandle h = startProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        HttpResult large = httpsRequest(trust, base + "/large", "GET", null);
        assertEquals(200, large.status());
        assertArrayEquals(LARGE_DATA, large.body);

        HttpResult stream = httpsRequest(trust, base + "/stream", "GET", null);
        assertEquals(200, stream.status());
        assertEquals("part1-part2-part3", stream.bodyText());

        // 同一 TLS 连接上先 HEAD 再 GET，验证 HEAD 不会把响应体字节写给客户端而破坏后续分帧
        try (SSLSocket socket = openRawClient(trust, h.port())) {
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            out.write(("HEAD /large HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse head = readRawResponse(in, true, false);
            assertEquals(200, head.status());
            assertEquals(String.valueOf(LARGE_DATA.length), HttpCodec.firstValue(head.headers(), "Content-Length"));
            assertEquals(0, head.body().length);

            out.write(("GET /echo?after=head HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse after = readRawResponse(in, false, false);
            assertEquals(200, after.status());
            assertTrue(after.bodyText().contains("query=after=head"));
        }

        // HTTP/1.0 客户端请求 chunked 后端：代理应解码为原始字节并关闭连接定界
        try (SSLSocket socket = openRawClient(trust, h.port())) {
            socket.getOutputStream().write("GET /stream HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            RawResponse resp = readRawResponse(socket.getInputStream(), false, true);
            assertEquals(200, resp.status());
            assertNull(HttpCodec.firstValue(resp.headers(), "Transfer-Encoding"),
                    "HTTP/1.0 客户端不应收到 Transfer-Encoding: chunked");
            assertEquals("part1-part2-part3", resp.bodyText());
        }
    }

    @Test
    void keepAliveChunkedUploadAndExpectContinue() throws Exception {
        ProxyHandle h = startProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());

        try (SSLSocket socket = openRawClient(trust, h.port())) {
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = socket.getOutputStream();

            out.write(("GET /echo?r=1 HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse r1 = readRawResponse(in, false, false);
            assertEquals(200, r1.status());
            assertTrue(r1.bodyText().contains("query=r=1"));

            // 同一连接第二个请求：chunked 请求体
            out.write(("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\n"
                    + "Transfer-Encoding: chunked\r\n\r\n"
                    + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse r2 = readRawResponse(in, false, false);
            assertEquals(200, r2.status(), r2.bodyText());
            assertTrue(r2.bodyText().contains("bodyLen=11"), r2.bodyText());
            assertTrue(r2.bodyText().contains("sha256=" + HexFormat.of().formatHex(sha256("hello world".getBytes(StandardCharsets.UTF_8)))));

            // 同一连接第三个请求：Expect: 100-continue，代理由代理直接代答 100 后再接收请求体
            out.write(("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\n"
                    + "Content-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            String interimLine = HttpCodec.readLine(in, new int[]{65536}, 32768);
            assertEquals("HTTP/1.1 100 Continue", interimLine);
            assertTrue(HttpCodec.readHeaders(in, new int[]{65536}).isEmpty());

            out.write("12345".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse r3 = readRawResponse(in, false, false);
            assertEquals(200, r3.status());
            assertTrue(r3.bodyText().contains("bodyLen=5"));
        }
    }

    @Test
    void rejectsSmugglingConnectAndIsNotOpenProxy() throws Exception {
        ProxyHandle h = startProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());

        RawResponse connect = rawRoundTrip(trust, h.port(),
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n", true);
        assertEquals(405, connect.status());

        RawResponse teCl = rawRoundTrip(trust, h.port(),
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", true);
        assertEquals(400, teCl.status());

        RawResponse dupCl = rawRoundTrip(trust, h.port(),
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n12345", true);
        assertEquals(400, dupCl.status());

        RawResponse fold = rawRoundTrip(trust, h.port(),
                "GET /echo HTTP/1.1\r\nHost: localhost\r\nFold: a\r\n b\r\n\r\n", true);
        assertEquals(400, fold.status());

        // 绝对 URI 请求也只转发到配置的后端，绝不成为开放代理
        RawResponse abs = rawRoundTrip(trust, h.port(),
                "GET http://evil.example.com:9999/echo?from=abs HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, abs.status(), abs.bodyText());
        assertTrue(abs.bodyText().contains("path=/echo"), abs.bodyText());
        assertTrue(abs.bodyText().contains("query=from=abs"), abs.bodyText());
        assertTrue(abs.bodyText().contains("host=127.0.0.1:" + backendPort), abs.bodyText());
    }

    @Test
    void webSocketTunnelBidirectionalEchoAndClosePropagation() throws Exception {
        CountDownLatch firstBackendSawEof = new CountDownLatch(1);
        try (ServerSocket wsBackend = new ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))) {
            wsBackend.setSoTimeout(10_000);
            Thread serverThread = new Thread(() -> {
                try {
                    // 连接 1：回显直到客户端断开，验证 客户端断开 -> 代理 -> 后端 的关闭传播
                    try (Socket c1 = wsBackend.accept()) {
                        c1.setSoTimeout(8_000);
                        InputStream in = new BufferedInputStream(c1.getInputStream());
                        OutputStream out = c1.getOutputStream();
                        readHttpHeadUntilBlankLine(in);
                        out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                + "Connection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        out.flush();
                        byte[] buf = new byte[1024];
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            out.write(buf, 0, n);
                            out.flush();
                        }
                        firstBackendSawEof.countDown();
                    }

                    // 连接 2：回一次后由后端主动断开，验证 后端断开 -> 代理 -> 客户端 的关闭传播
                    try (Socket c2 = wsBackend.accept()) {
                        c2.setSoTimeout(8_000);
                        InputStream in = new BufferedInputStream(c2.getInputStream());
                        OutputStream out = c2.getOutputStream();
                        readHttpHeadUntilBlankLine(in);
                        out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                + "Connection: Upgrade\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        out.flush();
                        byte[] four = in.readNBytes(4);
                        out.write("got:".getBytes(StandardCharsets.ISO_8859_1));
                        out.write(four);
                        out.flush();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }, "ws-test-backend");
            serverThread.setDaemon(true);
            serverThread.start();

            Path ksDir = tempDir.resolve("ws-ks");
            ProxyHandle h = startProxyRaw(
                    "--listen-host", "127.0.0.1", "--listen-port", "0",
                    "-t", "127.0.0.1:" + wsBackend.getLocalPort(),
                    "--keystore", ksDir.resolve("server.p12").toString());
            SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());

            // 场景 1：客户端发起双向数据并先关闭
            SSLSocket c1 = openRawClient(trust, h.port());
            c1.getOutputStream().write(upgradeRequest(h.port()).getBytes(StandardCharsets.ISO_8859_1));
            c1.getOutputStream().flush();
            RawResponse up1 = readRawResponse(c1.getInputStream(), true, false);
            assertEquals(101, up1.status(), up1.statusLine());

            byte[] msg1 = "hello-tunnel-frame".getBytes(StandardCharsets.UTF_8);
            c1.getOutputStream().write(msg1);
            c1.getOutputStream().flush();
            byte[] echo1 = c1.getInputStream().readNBytes(msg1.length);
            assertArrayEquals(msg1, echo1);
            c1.close();
            assertTrue(firstBackendSawEof.await(5, TimeUnit.SECONDS),
                    "客户端关闭隧道后，后端应在超时前读到 EOF");

            // 场景 2：后端先关闭，客户端应及时读到 EOF 而不是一直挂起
            try (SSLSocket c2 = openRawClient(trust, h.port())) {
                c2.getOutputStream().write(upgradeRequest(h.port()).getBytes(StandardCharsets.ISO_8859_1));
                c2.getOutputStream().flush();
                RawResponse up2 = readRawResponse(c2.getInputStream(), true, false);
                assertEquals(101, up2.status(), up2.statusLine());

                c2.getOutputStream().write("abcd".getBytes(StandardCharsets.UTF_8));
                c2.getOutputStream().flush();
                byte[] echo2 = c2.getInputStream().readNBytes(8);
                assertEquals("got:abcd", new String(echo2, StandardCharsets.UTF_8));

                c2.setSoTimeout(4_000);
                int afterClose = c2.getInputStream().read();
                assertEquals(-1, afterClose, "后端关闭隧道后，客户端应收到 EOF");
            }
            serverThread.join(5_000);
        }
    }

    @Test
    void backendDownReturns502() throws Exception {
        int deadPort;
        try (ServerSocket s = new ServerSocket(0)) {
            deadPort = s.getLocalPort();
        }
        Path ksDir = tempDir.resolve("dead-ks");
        ProxyHandle h = startProxyRaw(
                "--listen-host", "127.0.0.1", "--listen-port", "0",
                "-t", "127.0.0.1:" + deadPort,
                "--keystore", ksDir.resolve("server.p12").toString());
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        HttpResult resp = httpsRequest(trust, "https://127.0.0.1:" + h.port() + "/echo", "GET", null);
        assertEquals(502, resp.status());
        assertTrue(resp.bodyText().contains("502"));
    }

    @Test
    void pemKeystoreAndJksImportModesWorkEndToEnd() throws Exception {
        // 先用自动生成模式产出证书材料
        Path srcP12 = tempDir.resolve("material/server.p12");
        new CertificateManager().createSslContext(ProxyConfig.parse(new String[]{
                "--keystore", srcP12.toString(), "--keystore-password", "matPass1"
        }));
        Path srcCrt = srcP12.resolveSibling("server.crt");
        Path srcKey = srcP12.resolveSibling("server.key");
        assertTrue(Files.exists(srcCrt) && Files.exists(srcKey));

        // 1) PEM 导入（PKCS#8 明文私钥 + X.509 证书）
        ProxyHandle pemProxy = startProxyRaw(
                "--listen-host", "127.0.0.1", "--listen-port", "0",
                "-t", "127.0.0.1:" + backendPort,
                "--cert", srcCrt.toString(), "--key", srcKey.toString());
        SSLContext trust = clientContextTrusting(srcCrt);
        HttpResult pemResp = httpsRequest(trust, "https://127.0.0.1:" + pemProxy.port() + "/echo", "GET", null);
        assertEquals(200, pemResp.status(), pemResp.bodyText());
        pemProxy.proxy().stop();

        // 2) 现有 PKCS12 证书库导入
        ProxyHandle p12Proxy = startProxyRaw(
                "--listen-host", "127.0.0.1", "--listen-port", "0",
                "-t", "127.0.0.1:" + backendPort,
                "--keystore", srcP12.toString(), "--keystore-password", "matPass1");
        HttpResult p12Resp = httpsRequest(trust, "https://127.0.0.1:" + p12Proxy.port() + "/echo", "GET", null);
        assertEquals(200, p12Resp.status(), p12Resp.bodyText());
        p12Proxy.proxy().stop();

        // 3) 独立 keyPass + 指定 alias 的 JKS 证书库导入
        Path jks = tempDir.resolve("material/imported.jks");
        new CertificateManager().createSslContext(ProxyConfig.parse(new String[]{
                "--keystore", jks.toString(),
                "--keystore-password", "jksStorePass",
                "--key-password", "jksKeyPass",
                "--alias", "https-entry"
        }));
        Path jksCrt = jks.resolveSibling("imported.crt");
        SSLContext jksTrust = clientContextTrusting(jksCrt);

        ProxyHandle jksProxy = startProxyRaw(
                "--listen-host", "127.0.0.1", "--listen-port", "0",
                "-t", "127.0.0.1:" + backendPort,
                "--keystore", jks.toString(),
                "--keystore-password", "jksStorePass",
                "--key-password", "jksKeyPass",
                "--alias", "https-entry");
        HttpResult jksResp = httpsRequest(jksTrust, "https://127.0.0.1:" + jksProxy.port() + "/echo", "GET", null);
        assertEquals(200, jksResp.status(), jksResp.bodyText());
    }

    @Test
    void camouflageAuthModeLooksLikeStaticSiteBeforeAuthentication() throws Exception {
        ProxyHandle h = startAuthProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());

        RawResponse notFound = rawRoundTrip(trust, h.port(),
                "GET /api HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(404, notFound.status());
        assertEquals("ordinary-not-found", notFound.bodyText());
        assertEquals("text/html", HttpCodec.firstValue(notFound.headers(), "Content-Type"));
        assertNull(HttpCodec.firstValue(notFound.headers(), "Allow"));
        assertTrue(HttpCodec.firstValue(notFound.headers(), "Server").startsWith("nginx/"));
        assertNotNull(HttpCodec.firstValue(notFound.headers(), "Date"));

        String[] methodRequests = {
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        };
        for (String request : methodRequests) {
            RawResponse response = rawRoundTrip(trust, h.port(), request, false);
            assertEquals(405, response.status(), request);
            assertTrue(response.bodyText().contains("405 Not Allowed"), response.bodyText());
            assertNull(HttpCodec.firstValue(response.headers(), "Allow"));
        }

        RawResponse optionsStar = rawRoundTrip(trust, h.port(),
                "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(400, optionsStar.status());
        assertTrue(optionsStar.bodyText().contains("400 Bad Request"));

        RawResponse badPercent = rawRoundTrip(trust, h.port(),
                "GET /%ZZ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(400, badPercent.status());
        assertTrue(badPercent.bodyText().contains("400 Bad Request"));

        RawResponse badVersion = rawRoundTrip(trust, h.port(),
                "GET / HTTP/9.9\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(505, badVersion.status());
        assertTrue(badVersion.bodyText().contains("505 HTTP Version Not Supported"));

        RawResponse missingHost = rawRoundTrip(trust, h.port(),
                "GET / HTTP/1.1\r\nConnection: close\r\n\r\n", false);
        assertEquals(400, missingHost.status());

        RawResponse ws = rawRoundTrip(trust, h.port(), upgradeRequest(h.port(), "/ws"), false);
        assertEquals(404, ws.status());
        assertEquals("ordinary-not-found", ws.bodyText());

        try (SSLSocket socket = openRawClient(trust, h.port())) {
            socket.getOutputStream().write("HEAD /unknown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            RawResponse head = readRawResponse(socket.getInputStream(), true, false);
            assertEquals(404, head.status());
            assertEquals(0, head.body().length);
            assertEquals("text/html", HttpCodec.firstValue(head.headers(), "Content-Type"));
        }

        RawResponse entry = rawRoundTrip(trust, h.port(), "GET " + h.config().getCamouflageEntryPath()
                + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, entry.status());
        assertTrue(entry.bodyText().contains("name=\"token\""));
    }

    @Test
    void camouflageAuthModeLogsInForwardsOriginalPathsAndLogsOut() throws Exception {
        ProxyHandle h = startAuthProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String entry = h.config().getCamouflageEntryPath();
        ByteArrayOutputStream logBytes = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        PrintStream capture = new PrintStream(logBytes, true, StandardCharsets.UTF_8);
        String cookie;
        try {
            System.setOut(capture);
            assertEquals("camouflage-home", httpsRequest(trust, "https://127.0.0.1:" + h.port() + "/", "GET", null).bodyText());
            RawResponse loginPage = rawRoundTrip(trust, h.port(), "GET " + entry
                    + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
            assertEquals(200, loginPage.status());
            assertTrue(loginPage.bodyText().contains("name=\"token\""));
            assertTrue(loginPage.bodyText().contains("method=\"post\""));

            RawResponse invalid = authLogin(h, "wrong-token");
            assertEquals(401, invalid.status());
            assertNull(HttpCodec.firstValue(invalid.headers(), "Set-Cookie"));
            RawResponse success = authLogin(h, "shared-token-123456");
            assertEquals(303, success.status());
            cookie = sessionCookie(success);
            String setCookie = HttpCodec.firstValue(success.headers(), "Set-Cookie");
            assertTrue(setCookie.contains("Secure"));
            assertTrue(setCookie.contains("HttpOnly"));
            assertTrue(setCookie.contains("SameSite=Strict"));
            assertEquals("/", HttpCodec.firstValue(success.headers(), "Location"));

            RawResponse authenticatedPage = authRequest(h, cookie, "GET", entry, null);
            assertEquals(200, authenticatedPage.status());
            assertTrue(authenticatedPage.bodyText().contains("认证成功"));
            assertTrue(authenticatedPage.bodyText().contains("继续访问后端"));
            assertTrue(authenticatedPage.bodyText().contains("退出认证"));
            assertTrue(authenticatedPage.bodyText().contains("action=\"" + entry + "/logout\""));
            assertFalse(authenticatedPage.bodyText().contains("name=\"token\""));

            RawResponse api = authRequest(h, cookie, "GET", "/echo?hardcoded=/api", null);
            assertEquals(200, api.status());
            assertTrue(api.bodyText().contains("path=/echo"));
            assertTrue(api.bodyText().contains("query=hardcoded=/api"));
            assertTrue(api.bodyText().contains("xfPrefix=null"));
            RawResponse root = authRequest(h, cookie, "GET", "/", null);
            assertTrue(root.bodyText().contains("backend-root"));
            RawResponse redirect = authRequest(h, cookie, "GET", "/redirect-root", null);
            assertEquals("/login?next=%2F", HttpCodec.firstValue(redirect.headers(), "Location"));

            String chunked = "POST /echo HTTP/1.1\r\nHost: localhost\r\nCookie: " + cookie
                    + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\nchunked-A\r\n0\r\n\r\n";
            RawResponse chunkedResponse = rawRoundTrip(trust, h.port(), chunked, false);
            assertEquals(200, chunkedResponse.status());
            assertTrue(chunkedResponse.bodyText().contains("bodyLen=9"));

            RawResponse logout = authRequest(h, cookie, "POST", entry + "/logout", new byte[0]);
            assertEquals(303, logout.status());
            assertEquals(entry, HttpCodec.firstValue(logout.headers(), "Location"));
            assertTrue(HttpCodec.firstValue(logout.headers(), "Set-Cookie").contains("Max-Age=0"));
            assertEquals(404, authRequest(h, cookie, "GET", "/echo", null).status());
        } finally {
            System.setOut(originalOut);
            capture.close();
        }
        String logs = logBytes.toString(StandardCharsets.UTF_8);
        assertFalse(logs.contains("shared-token-123456"));
        assertFalse(logs.contains(cookie));
        assertTrue(logs.contains("[secure-entry]"));
    }

    @Test
    void camouflageHostAllowlistControlsEntryModeBackend() throws Exception {
        ProxyHandle h = startCamouflageProxy(backendPort, false, false, false, 8081,
                "camouflage.entry.hosts=panel.example.com");
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String entry = h.config().getCamouflageEntryPath();

        RawResponse allowed = rawRoundTrip(trust, h.port(), "GET " + entry
                + " HTTP/1.1\r\nHost: panel.example.com:" + h.port() + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, allowed.status());
        assertTrue(allowed.bodyText().contains("backend-root"));

        RawResponse blocked = rawRoundTrip(trust, h.port(), "GET " + entry
                + " HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(404, blocked.status());
        assertEquals("ordinary-not-found", blocked.bodyText());
    }

    @Test
    void camouflageHostAllowlistControlsAuthEntryAndBackend() throws Exception {
        ProxyHandle h = startCamouflageProxy(backendPort, false, true, false, 8081,
                "camouflage.entry.hosts=panel.example.com,127.0.0.1");
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String entry = h.config().getCamouflageEntryPath();

        RawResponse domainLoginPage = rawRoundTrip(trust, h.port(), "GET " + entry
                + " HTTP/1.1\r\nHost: PaNel.Example.COM.:" + h.port() + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, domainLoginPage.status());
        assertTrue(domainLoginPage.bodyText().contains("name=\"token\""));
        RawResponse ipLoginPage = rawRoundTrip(trust, h.port(), "GET " + entry
                + " HTTP/1.1\r\nHost: 127.0.0.1:" + h.port() + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, ipLoginPage.status());
        RawResponse blockedLoginPage = rawRoundTrip(trust, h.port(), "GET " + entry
                + " HTTP/1.1\r\nHost: other.example.com\r\nConnection: close\r\n\r\n", false);
        assertEquals(404, blockedLoginPage.status());
        assertEquals("ordinary-not-found", blockedLoginPage.bodyText());

        String cookie = sessionCookie(authLogin(h, "shared-token-123456", "panel.example.com:" + h.port()));
        RawResponse domainApi = authRequest(h, cookie, "GET", "/echo", null, "panel.example.com:" + h.port());
        assertEquals(200, domainApi.status());
        RawResponse ipApi = authRequest(h, cookie, "GET", "/echo", null, "127.0.0.1:" + h.port());
        assertEquals(200, ipApi.status());
        RawResponse blockedApi = authRequest(h, cookie, "GET", "/echo", null, "other.example.com");
        assertEquals(404, blockedApi.status());
        assertEquals("ordinary-not-found", blockedApi.bodyText());
    }

    @Test
    void camouflageAuthModeKeepsConcurrentVisitorsIsolated() throws Exception {
        ProxyHandle h = startAuthProxy();
        String cookieA = sessionCookie(authLogin(h, "shared-token-123456"));
        String cookieB = sessionCookie(authLogin(h, "shared-token-123456"));
        assertNotEquals(cookieA, cookieB);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<java.util.concurrent.Callable<Void>> tasks = new ArrayList<>();
            for (String visitor : new String[]{"A", "B"}) {
                String cookie = visitor.equals("A") ? cookieA : cookieB;
                tasks.add(() -> {
                    for (int i = 0; i < 5; i++) {
                        byte[] body = new byte[200_000 + i];
                        for (int j = 0; j < body.length; j++) {
                            body[j] = (byte)(j + i + visitor.charAt(0));
                        }
                        HttpResult response = httpsRequest(trust, base + "/echo?user=" + visitor + "&i=" + i,
                                "POST", body, cookie);
                        assertEquals(200, response.status());
                        assertTrue(response.bodyText().contains("query=user=" + visitor + "&i=" + i));
                        assertTrue(response.bodyText().contains("bodyLen=" + body.length));
                        assertTrue(response.bodyText().contains("sha256=" + HexFormat.of().formatHex(sha256(body))));
                    }
                    return null;
                });
            }
            for (var result : pool.invokeAll(tasks)) {
                result.get();
            }
        } finally {
            pool.shutdownNow();
        }

        assertEquals(303, authRequest(h, cookieA, "POST", h.config().getCamouflageEntryPath() + "/logout", new byte[0]).status());
        assertEquals(404, authRequest(h, cookieA, "GET", "/echo", null).status());
        assertEquals(200, authRequest(h, cookieB, "GET", "/echo?user=B", null).status());
    }

    @Test
    void camouflageAuthModeSupportsWebSocketSessionCookie() throws Exception {
        try (ServerSocket wsBackend = new ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))) {
            wsBackend.setSoTimeout(10_000);
            String[] requestHead = new String[1];
            Thread serverThread = new Thread(() -> {
                try (Socket socket = wsBackend.accept()) {
                    socket.setSoTimeout(8_000);
                    InputStream in = new BufferedInputStream(socket.getInputStream());
                    OutputStream out = socket.getOutputStream();
                    requestHead[0] = readHttpHeadUntilBlankLine(in);
                    out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    byte[] data = in.readNBytes(4);
                    out.write("got:".getBytes(StandardCharsets.ISO_8859_1));
                    out.write(data);
                    out.flush();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }, "auth-ws-backend");
            serverThread.setDaemon(true);
            serverThread.start();

            ProxyHandle h = startAuthProxy(wsBackend.getLocalPort());
            String cookie = sessionCookie(authLogin(h, "shared-token-123456"));
            SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
            try (SSLSocket socket = openRawClient(trust, h.port())) {
                socket.getOutputStream().write(upgradeRequest(h.port(), "/ws", cookie).getBytes(StandardCharsets.ISO_8859_1));
                socket.getOutputStream().flush();
                assertEquals(101, readRawResponse(socket.getInputStream(), true, false).status());
                socket.getOutputStream().write("abcd".getBytes(StandardCharsets.UTF_8));
                socket.getOutputStream().flush();
                assertEquals("got:abcd", new String(socket.getInputStream().readNBytes(8), StandardCharsets.UTF_8));
                socket.setSoTimeout(4_000);
                assertEquals(-1, socket.getInputStream().read());
            }
            serverThread.join(5_000);
            assertNotNull(requestHead[0]);
            assertTrue(requestHead[0].startsWith("GET /ws HTTP/1.1"), requestHead[0]);
            assertTrue(requestHead[0].contains("Cookie: " + cookie));
        }
    }

    private RawResponse authLogin(ProxyHandle h, String token) throws Exception {
        return authLogin(h, token, "127.0.0.1:" + h.port());
    }

    private RawResponse authLogin(ProxyHandle h, String token, String host) throws Exception {
        byte[] form = ("token=" + URLEncoder.encode(token, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
        String request = "POST " + h.config().getCamouflageEntryPath() + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: " + form.length + "\r\nConnection: close\r\n\r\n";
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        return rawRoundTrip(trust, h.port(), request + new String(form, StandardCharsets.UTF_8), false);
    }

    private static String sessionCookie(RawResponse login) {
        String cookie = HttpCodec.firstValue(login.headers(), "Set-Cookie");
        assertNotNull(cookie);
        return cookie.split(";", 2)[0];
    }

    private RawResponse authRequest(ProxyHandle h, String cookie, String method, String path, byte[] body) throws Exception {
        return authRequest(h, cookie, method, path, body, "127.0.0.1:" + h.port());
    }

    private RawResponse authRequest(ProxyHandle h, String cookie, String method, String path, byte[] body, String host) throws Exception {
        StringBuilder request = new StringBuilder(method + " " + path + " HTTP/1.1\r\n")
                .append("Host: ").append(host).append("\r\nCookie: ").append(cookie).append("\r\n");
        if (body != null) {
            request.append("Content-Length: ").append(body.length).append("\r\n");
        }
        request.append("Connection: close\r\n\r\n");
        if (body != null) {
            request.append(new String(body, StandardCharsets.ISO_8859_1));
        }
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        return rawRoundTrip(trust, h.port(), request.toString(), false);
    }

    private byte[] backendJs() {
        return ("const http=\"http://127.0.0.1:" + backendPort + "/api?q=1\";"
                + "const ws=\"ws://localhost:" + backendPort + "/ws\";"
                + "const external=\"https://cdn.example.com/lib.js\";").getBytes(StandardCharsets.UTF_8);
    }

    private static String expectedBackendJs(String authority) {
        return "const http=\"https://" + authority + "/panel-secret-7f3a/api?q=1\";"
                + "const ws=\"wss://" + authority + "/panel-secret-7f3a/ws\";"
                + "const external=\"https://cdn.example.com/lib.js\";";
    }

    private void sendBackendJs(com.sun.net.httpserver.HttpExchange exchange, String encoding, int status,
                               String contentType) throws IOException {
        byte[] body = backendJs();
        if (encoding != null) {
            body = compressTestData(body, encoding);
            exchange.getResponseHeaders().set("Content-Encoding", encoding);
        }
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("ETag", "\"original-js\"");
        exchange.getResponseHeaders().set("Digest", "sha-256=original");
        exchange.getResponseHeaders().set("Accept-Ranges", "bytes");
        exchange.sendResponseHeaders(status, body.length);
        if (!"HEAD".equals(exchange.getRequestMethod())) {
            exchange.getResponseBody().write(body);
        }
        exchange.close();
    }

    private static byte[] compressTestData(byte[] input, String encoding) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (var stream = encoding.equals("gzip") ? new GZIPOutputStream(output) : new DeflaterOutputStream(output)) {
            stream.write(input);
        }
        return output.toByteArray();
    }

    private static String decompressTestData(byte[] input, String encoding) throws IOException {
        try (var stream = encoding.equals("gzip")
                ? new GZIPInputStream(new ByteArrayInputStream(input))
                : new InflaterInputStream(new ByteArrayInputStream(input))) {
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void camouflageServesStaticSiteAndRejectsUnsafePaths() throws Exception {
        ProxyHandle h = startCamouflageProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        HttpResult home = httpsRequest(trust, base + "/", "GET", null);
        assertEquals(200, home.status());
        assertEquals("camouflage-home", home.bodyText());
        assertEquals("text/html", headerValues(home.headers(), "Content-Type").get(0));
        assertTrue(headerValues(home.headers(), "Server").get(0).startsWith("nginx/"));
        assertFalse(headerValues(home.headers(), "Date").isEmpty());
        assertFalse(headerValues(home.headers(), "Last-Modified").isEmpty());
        assertFalse(headerValues(home.headers(), "ETag").isEmpty());
        assertEquals("bytes", headerValues(home.headers(), "Accept-Ranges").get(0));
        assertTrue(headerValues(home.headers(), "X-Content-Type-Options").isEmpty());

        HttpResult script = httpsRequest(trust, base + "/assets/app.js?v=1", "GET", null);
        assertEquals(200, script.status());
        assertEquals("console.log('ok');", script.bodyText());
        assertTrue(headerValues(script.headers(), "Content-Type").get(0).contains("javascript"));
        assertEquals("docs-home", httpsRequest(trust, base + "/docs/", "GET", null).bodyText());

        HttpResult head = httpsRequest(trust, base + "/", "HEAD", null);
        assertEquals(200, head.status());
        assertEquals(0, head.body().length);
        assertEquals(String.valueOf("camouflage-home".getBytes(StandardCharsets.UTF_8).length),
                headerValues(head.headers(), "Content-Length").get(0));
        assertEquals(404, httpsRequest(trust, base + "/missing", "GET", null).status());
        assertEquals(404, httpsRequest(trust, base + "/echo", "GET", null).status());
        assertEquals(404, httpsRequest(trust, base + "/panel-secret-7f3a-other/echo", "GET", null).status());
        assertEquals(404, httpsRequest(trust, base + "/PANEL-SECRET-7F3A/echo", "GET", null).status());

        HttpResult post = httpsRequest(trust, base + "/", "POST", "x".getBytes(StandardCharsets.UTF_8));
        assertEquals(405, post.status());
        assertTrue(post.bodyText().contains("405 Not Allowed"));
        assertTrue(headerValues(post.headers(), "Allow").isEmpty());

        String[] badRequestPaths = {"/../outside-secret.txt", "/%2e%2e/outside-secret.txt",
                "/assets/%2e%2e/%2e%2e/outside-secret.txt", "/%ZZ"};
        for (String path : badRequestPaths) {
            RawResponse response = rawRoundTrip(trust, h.port(), "GET " + path
                    + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", true);
            assertEquals(400, response.status(), path);
            assertTrue(response.bodyText().contains("400 Bad Request"), path);
            assertFalse(response.bodyText().contains("must-not-be-served"));
        }
        RawResponse backslash = rawRoundTrip(trust, h.port(), "GET /assets/%5c..%5coutside-secret.txt"
                + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", true);
        assertEquals(404, backslash.status());
        assertFalse(backslash.bodyText().contains("must-not-be-served"));

        try (SSLSocket socket = openRawClient(trust, h.port())) {
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            out.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            assertEquals(200, readRawResponse(in, false, false).status());
            out.write("GET /docs/ HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            RawResponse docs = readRawResponse(in, false, false);
            assertEquals(200, docs.status());
            assertEquals("docs-home", docs.bodyText());
            out.write(("GET / HTTP/1.1\r\nHost: localhost\r\nFold: a\r\n b\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            assertEquals(400, readRawResponse(in, true, false).status());
        }
    }

    @Test
    void camouflageStaticSiteFollowsNginxBehavior() throws Exception {
        ProxyHandle h = startCamouflageProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        assertEquals("camouflage-home", rawRoundTrip(trust, h.port(),
                "GET // HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false).bodyText());
        assertEquals("camouflage-home", rawRoundTrip(trust, h.port(),
                "GET /./index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false).bodyText());
        assertEquals("camouflage-home", rawRoundTrip(trust, h.port(),
                "GET /index.html/.. HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false).bodyText());
        assertEquals(404, rawRoundTrip(trust, h.port(),
                "GET /index.html/. HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false).status());
        assertEquals("console.log('ok');", httpsRequest(trust, base + "/assets//app.js", "GET", null).bodyText());

        RawResponse http10 = rawRoundTrip(trust, h.port(),
                "GET / HTTP/1.0\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, http10.status());
        assertEquals("camouflage-home", http10.bodyText());

        RawResponse redirect = rawRoundTrip(trust, h.port(),
                "GET /docs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(301, redirect.status());
        String location = HttpCodec.firstValue(redirect.headers(), "Location");
        assertNotNull(location);
        assertTrue(location.endsWith("/docs/"), location);

        RawResponse emptyDir = rawRoundTrip(trust, h.port(),
                "GET /empty/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(403, emptyDir.status());
        assertTrue(emptyDir.bodyText().contains("403 Forbidden"));

        RawResponse ranged = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-6\r\nConnection: close\r\n\r\n", false);
        assertEquals(206, ranged.status());
        assertEquals("console", ranged.bodyText());
        assertEquals("bytes 0-6/18", HttpCodec.firstValue(ranged.headers(), "Content-Range"));

        RawResponse suffix = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-4\r\nConnection: close\r\n\r\n", false);
        assertEquals(206, suffix.status());
        assertEquals("k');", suffix.bodyText());
        assertEquals("bytes 14-17/18", HttpCodec.firstValue(suffix.headers(), "Content-Range"));

        RawResponse unsatisfiable = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nRange: bytes=9999-\r\nConnection: close\r\n\r\n", false);
        assertEquals(416, unsatisfiable.status());
        assertEquals("bytes */18", HttpCodec.firstValue(unsatisfiable.headers(), "Content-Range"));

        RawResponse multipart = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-6,14-17\r\nConnection: close\r\n\r\n", false);
        assertEquals(206, multipart.status());
        String contentType = HttpCodec.firstValue(multipart.headers(), "Content-Type");
        assertNotNull(contentType);
        assertTrue(contentType.startsWith("multipart/byteranges; boundary="), contentType);
        String boundary = contentType.substring(contentType.indexOf("boundary=") + "boundary=".length());
        assertTrue(multipart.bodyText().contains("console"));
        assertTrue(multipart.bodyText().contains("k');"));
        assertTrue(multipart.bodyText().contains("--" + boundary + "--"));
        assertEquals(String.valueOf(multipart.body().length), HttpCodec.firstValue(multipart.headers(), "Content-Length"));

        StringBuilder excessiveRanges = new StringBuilder();
        for (int i = 0; i < 17; i++) {
            if (i > 0) {
                excessiveRanges.append(',');
            }
            excessiveRanges.append("0-0");
        }
        RawResponse limited = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nRange: bytes=" + excessiveRanges
                        + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(416, limited.status());
        assertEquals("bytes */18", HttpCodec.firstValue(limited.headers(), "Content-Range"));

        try (SSLSocket socket = openRawClient(trust, h.port())) {
            socket.getOutputStream().write(("HEAD /assets/app.js HTTP/1.1\r\nHost: localhost\r\n"
                    + "Range: bytes=0-6,14-17\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            RawResponse head = readRawResponse(socket.getInputStream(), true, false);
            assertEquals(206, head.status());
            assertEquals(0, head.body().length);
            assertTrue(Long.parseLong(HttpCodec.firstValue(head.headers(), "Content-Length")) > 0);
        }

        HttpResult meta = httpsRequest(trust, base + "/assets/app.js", "GET", null);
        String etag = headerValues(meta.headers(), "ETag").get(0);
        RawResponse cached = rawRoundTrip(trust, h.port(),
                "GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: " + etag
                        + "\r\nConnection: close\r\n\r\n", false);
        assertEquals(304, cached.status());
        assertEquals(0, cached.body().length);
    }

    @Test
    void staticProxyUsesIndependentUpstreamAndLeavesMainEntryUntouched() throws Exception {
        StaticServerHandle upstream = startStaticUpstream();
        ProxyHandle h = startStaticProxyCamouflageProxy(upstream.port(), false);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());

        RawResponse root = rawRoundTrip(trust, h.port(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, root.status(), root.bodyText());
        assertTrue(root.bodyText().contains("static-upstream"));
        assertTrue(root.bodyText().contains("host=127.0.0.1:" + upstream.port()));
        RawResponse other = rawRoundTrip(trust, h.port(),
                "GET /not-local?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertTrue(other.bodyText().contains("path=/not-local"));
        assertTrue(other.bodyText().contains("query=x=1"));
        assertEquals(2, upstream.hits().get());
        assertEquals(0, mainRootHits.get());

        RawResponse main = rawRoundTrip(trust, h.port(),
                "GET /panel-secret-7f3a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, main.status());
        assertTrue(main.bodyText().contains("backend-root"));
        assertEquals(1, mainRootHits.get());
        assertEquals(2, upstream.hits().get());

        ProxyHandle local = startCamouflageProxy();
        SSLContext localTrust = clientContextTrusting(local.config().exportedCertPemPath());
        HttpResult localRoot = httpsRequest(localTrust, "https://127.0.0.1:" + local.port() + "/", "GET", null);
        assertEquals("camouflage-home", localRoot.bodyText());
        assertEquals(2, upstream.hits().get());
    }

    @Test
    void staticProxyAuthKeepsAuthenticationPagesLocal() throws Exception {
        StaticServerHandle upstream = startStaticUpstream();
        ProxyHandle h = startStaticProxyCamouflageProxy(upstream.port(), true);
        assertTrue(authRequest(h, null, "GET", "/", null).bodyText().contains("static-upstream"));
        assertEquals(1, upstream.hits().get());

        RawResponse loginPage = authRequest(h, null, "GET", "/panel-secret-7f3a", null);
        assertEquals(200, loginPage.status());
        assertTrue(loginPage.bodyText().contains("身份验证"));
        assertEquals(1, upstream.hits().get());
        String cookie = sessionCookie(authLogin(h, "shared-token-123456"));
        assertEquals(1, upstream.hits().get());

        RawResponse main = authRequest(h, cookie, "GET", "/", null);
        assertEquals(200, main.status());
        assertTrue(main.bodyText().contains("backend-root"));
        assertEquals(1, mainRootHits.get());
        assertEquals(1, upstream.hits().get());
        assertTrue(authRequest(h, null, "GET", "/again", null).bodyText().contains("path=/again"));
        assertEquals(2, upstream.hits().get());
    }

    @Test
    void staticProxyPreservesStreamingBodiesAndStaticHeaders() throws Exception {
        StaticServerHandle upstream = startStaticUpstream();
        ProxyHandle h = startStaticProxyCamouflageProxy(upstream.port(), false);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String base = "https://127.0.0.1:" + h.port();

        assertArrayEquals(LARGE_DATA, httpsRequest(trust, base + "/large", "GET", null).body());
        assertEquals("static-part1-static-part2", httpsRequest(trust, base + "/stream", "GET", null).bodyText());
        RawResponse gzip = rawRoundTrip(trust, h.port(),
                "GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals("static-gzip", decompressTestData(gzip.body(), "gzip"));

        RawResponse range = rawRoundTrip(trust, h.port(),
                "GET /range HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-5\r\nConnection: close\r\n\r\n", false);
        assertEquals(206, range.status());
        assertEquals("2345", range.bodyText());
        assertEquals("bytes 2-5/10", HttpCodec.firstValue(range.headers(), "Content-Range"));
        assertEquals("\"static-etag\"", HttpCodec.firstValue(range.headers(), "ETag"));
        RawResponse cached = rawRoundTrip(trust, h.port(),
                "GET /conditional HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"static-etag\"\r\nConnection: close\r\n\r\n", false);
        assertEquals(304, cached.status());
        assertEquals(0, cached.body().length);

        RawResponse redirect = rawRoundTrip(trust, h.port(),
                "GET /redirect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(302, redirect.status());
        assertEquals("https://localhost/moved", HttpCodec.firstValue(redirect.headers(), "Location"));
        RawResponse chunked = rawRoundTrip(trust, h.port(),
                "POST /submit HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", false);
        assertEquals(200, chunked.status());
        assertTrue(chunked.bodyText().contains("method=POST"));
        assertTrue(chunked.bodyText().contains("bodyLen=11"));

        try (SSLSocket socket = openRawClient(trust, h.port())) {
            socket.getOutputStream().write("HEAD /large HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            RawResponse head = readRawResponse(socket.getInputStream(), true, false);
            assertEquals(200, head.status());
            assertEquals(String.valueOf(LARGE_DATA.length), HttpCodec.firstValue(head.headers(), "Content-Length"));
            assertEquals(0, head.body().length);
        }
    }

    @Test
    void staticProxyFailureUsesLocalErrorPageWithoutLeakingTarget() throws Exception {
        int deadPort;
        try (ServerSocket socket = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            deadPort = socket.getLocalPort();
        }
        ProxyHandle h = startStaticProxyCamouflageProxy(deadPort, false);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        RawResponse failure = rawRoundTrip(trust, h.port(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(502, failure.status());
        assertTrue(failure.bodyText().contains("502 Bad Gateway"));
        assertFalse(failure.bodyText().contains(String.valueOf(deadPort)));
        assertFalse(failure.bodyText().contains("无法取得后端连接"));

        RawResponse main = rawRoundTrip(trust, h.port(),
                "GET /panel-secret-7f3a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", false);
        assertEquals(200, main.status());
        assertTrue(main.bodyText().contains("backend-root"));
    }

    @Test
    void camouflageJsRewriteUsesAccessAddressAndReframesResponses() throws Exception {
        ProxyHandle h = startCamouflageProxy(true);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String expected = expectedBackendJs("panel.example:9443");

        for (String path : new String[]{"/js", "/js-chunked"}) {
            RawResponse response = rawRoundTrip(trust, h.port(), "GET /panel-secret-7f3a" + path
                    + " HTTP/1.1\r\nHost: panel.example:9443\r\nConnection: close\r\n\r\n", false);
            assertEquals(200, response.status(), path);
            assertEquals(expected, response.bodyText(), path);
            assertEquals("chunked", HttpCodec.firstValue(response.headers(), "Transfer-Encoding"));
            assertNull(HttpCodec.firstValue(response.headers(), "Content-Length"));
            assertNull(HttpCodec.firstValue(response.headers(), "ETag"));
            assertNull(HttpCodec.firstValue(response.headers(), "Digest"));
            assertNull(HttpCodec.firstValue(response.headers(), "Accept-Ranges"));
        }

        RawResponse http10 = rawRoundTrip(trust, h.port(), "GET /panel-secret-7f3a/js HTTP/1.0\r\n"
                + "Host: panel.example\r\n\r\n", true);
        assertEquals(200, http10.status());
        assertEquals(expectedBackendJs("panel.example"), http10.bodyText());
        assertNull(HttpCodec.firstValue(http10.headers(), "Transfer-Encoding"));
        assertNull(HttpCodec.firstValue(http10.headers(), "Content-Length"));

        for (String path : new String[]{"/js-partial", "/js-binary"}) {
            RawResponse response = rawRoundTrip(trust, h.port(), "GET /panel-secret-7f3a" + path
                    + " HTTP/1.1\r\nHost: panel.example:9443\r\nConnection: close\r\n\r\n", false);
            assertEquals(new String(backendJs(), StandardCharsets.UTF_8), response.bodyText(), path);
            assertEquals(String.valueOf(backendJs().length), HttpCodec.firstValue(response.headers(), "Content-Length"));
        }

        ProxyHandle disabled = startCamouflageProxy(false);
        SSLContext disabledTrust = clientContextTrusting(disabled.config().exportedCertPemPath());
        RawResponse original = rawRoundTrip(disabledTrust, disabled.port(), "GET /panel-secret-7f3a/js HTTP/1.1\r\n"
                + "Host: panel.example:9443\r\nConnection: close\r\n\r\n", false);
        assertEquals(new String(backendJs(), StandardCharsets.UTF_8), original.bodyText());
        assertEquals(String.valueOf(backendJs().length), HttpCodec.firstValue(original.headers(), "Content-Length"));
    }

    @Test
    void camouflageJsRewriteSupportsGzipAndDeflate() throws Exception {
        ProxyHandle h = startCamouflageProxy(true);
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        for (String encoding : new String[]{"gzip", "deflate"}) {
            RawResponse response = rawRoundTrip(trust, h.port(), "GET /panel-secret-7f3a/js-" + encoding
                    + " HTTP/1.1\r\nHost: panel.example\r\nConnection: close\r\n\r\n", false);
            assertEquals(200, response.status(), encoding);
            assertEquals(encoding, HttpCodec.firstValue(response.headers(), "Content-Encoding"));
            assertEquals("chunked", HttpCodec.firstValue(response.headers(), "Transfer-Encoding"));
            assertNull(HttpCodec.firstValue(response.headers(), "Content-Length"));
            assertEquals(expectedBackendJs("panel.example"), decompressTestData(response.body(), encoding), encoding);
        }
    }

    @Test
    void camouflageStartCreatesMissingWebDirectory() throws Exception {
        Path configDir = tempDir.resolve("auto-create-web");
        Files.createDirectories(configDir);
        Path config = configDir.resolve("proxy.properties");
        Files.writeString(config, "listen.host=127.0.0.1\nlisten.port=0\n"
                + "target.host=127.0.0.1\ntarget.port=" + backendPort + "\n"
                + "keystore.path=certs/server.p12\ncamouflage.enabled=true\n"
                + "camouflage.web.root=missing-web\ncamouflage.entry.path=/random-entry\n", StandardCharsets.UTF_8);
        ProxyConfig cfg = ProxyConfig.load(config);
        assertFalse(Files.exists(cfg.getCamouflageWebRoot()));
        ProxyHandle h = startProxyConfig(cfg);
        assertTrue(Files.isDirectory(cfg.getCamouflageWebRoot()));
        SSLContext trust = clientContextTrusting(cfg.exportedCertPemPath());
        assertEquals(403, httpsRequest(trust, "https://127.0.0.1:" + h.port() + "/", "GET", null).status());
    }

    @Test
    void camouflageSecureEntryMapsBackendRequestsAndRedactsLogs() throws Exception {
        ProxyHandle h = startCamouflageProxy();
        SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
        String entry = "/panel-secret-7f3a";
        String base = "https://127.0.0.1:" + h.port();
        ByteArrayOutputStream logBytes = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        PrintStream capture = new PrintStream(logBytes, true, StandardCharsets.UTF_8);

        try {
            System.setOut(capture);
            HttpResult root = httpsRequest(trust, base + entry, "GET", null);
            assertEquals(200, root.status());
            assertTrue(root.bodyText().contains("backend-root"));
            assertTrue(root.bodyText().contains("path=/"));

            HttpResult get = httpsRequest(trust, base + entry + "/echo?from=camouflage", "GET", null);
            assertEquals(200, get.status());
            assertTrue(get.bodyText().contains("path=/echo"));
            assertTrue(get.bodyText().contains("query=from=camouflage"));
            assertTrue(get.bodyText().contains("xfPrefix=" + entry));

            byte[] body = "secret-body".getBytes(StandardCharsets.UTF_8);
            HttpResult post = httpsRequest(trust, base + entry + "/echo", "POST", body);
            assertEquals(200, post.status());
            assertTrue(post.bodyText().contains("bodyLen=" + body.length));
            assertTrue(post.bodyText().contains("sha256=" + HexFormat.of().formatHex(sha256(body))));

            RawResponse forged = rawRoundTrip(trust, h.port(), "GET " + entry + "/echo HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + h.port() + "\r\nX-Forwarded-Prefix: /forged\r\nConnection: close\r\n\r\n", false);
            assertEquals(200, forged.status());
            assertTrue(forged.bodyText().contains("xfPrefix=" + entry));
            assertFalse(forged.bodyText().contains("xfPrefix=/forged"));

            HttpResult absoluteRedirect = httpsRequest(trust, base + entry + "/redirect", "GET", null);
            assertEquals(List.of("https://127.0.0.1:" + h.port() + entry + "/moved"),
                    headerValues(absoluteRedirect.headers(), "Location"));
            assertEquals(List.of("http://other.example.com/x"),
                    headerValues(absoluteRedirect.headers(), "Location-External"));
            HttpResult rootRedirect = httpsRequest(trust, base + entry + "/redirect-root", "GET", null);
            assertEquals(List.of(entry + "/login?next=%2F"), headerValues(rootRedirect.headers(), "Location"));
        } finally {
            System.setOut(originalOut);
            capture.close();
        }

        String logs = logBytes.toString(StandardCharsets.UTF_8);
        assertTrue(logs.contains("[secure-entry]"));
        assertFalse(logs.contains(entry));
    }

    @Test
    void camouflageWebSocketUsesSecureEntryAndStripsPrefix() throws Exception {
        try (ServerSocket wsBackend = new ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))) {
            wsBackend.setSoTimeout(10_000);
            String[] requestHead = new String[1];
            Thread serverThread = new Thread(() -> {
                try (Socket socket = wsBackend.accept()) {
                    socket.setSoTimeout(8_000);
                    InputStream in = new BufferedInputStream(socket.getInputStream());
                    OutputStream out = socket.getOutputStream();
                    requestHead[0] = readHttpHeadUntilBlankLine(in);
                    out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    byte[] data = in.readNBytes(4);
                    out.write("got:".getBytes(StandardCharsets.ISO_8859_1));
                    out.write(data);
                    out.flush();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }, "camouflage-ws-backend");
            serverThread.setDaemon(true);
            serverThread.start();

            ProxyHandle h = startCamouflageProxy(wsBackend.getLocalPort());
            SSLContext trust = clientContextTrusting(h.config().exportedCertPemPath());
            try (SSLSocket socket = openRawClient(trust, h.port())) {
                socket.getOutputStream().write(upgradeRequest(h.port(), "/panel-secret-7f3a/ws").getBytes(StandardCharsets.ISO_8859_1));
                socket.getOutputStream().flush();
                RawResponse upgrade = readRawResponse(socket.getInputStream(), true, false);
                assertEquals(101, upgrade.status(), upgrade.statusLine());
                socket.getOutputStream().write("abcd".getBytes(StandardCharsets.UTF_8));
                socket.getOutputStream().flush();
                byte[] echo = socket.getInputStream().readNBytes(8);
                assertEquals("got:abcd", new String(echo, StandardCharsets.UTF_8));
                socket.setSoTimeout(4_000);
                assertEquals(-1, socket.getInputStream().read());
            }
            serverThread.join(5_000);
            assertNotNull(requestHead[0]);
            assertTrue(requestHead[0].startsWith("GET /ws HTTP/1.1"), requestHead[0]);
        }
    }

    private static String upgradeRequest(int port) {
        return upgradeRequest(port, "/ws", null);
    }

    private static String upgradeRequest(int port, String path) {
        return upgradeRequest(port, path, null);
    }

    private static String upgradeRequest(int port, String path, String cookie) {
        return "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                + (cookie == null ? "" : "Cookie: " + cookie + "\r\n")
                + "Sec-WebSocket-Version: 13\r\n\r\n";
    }

    private static String readHttpHeadUntilBlankLine(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        byte[] end = {'\r', '\n', '\r', '\n'};
        while (matched < 4) {
            int b = in.read();
            if (b == -1) {
                throw new java.io.EOFException("客户端在请求头结束前断开");
            }
            head.write(b);
            matched = (b == (end[matched] & 0xFF)) ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        return head.toString(StandardCharsets.ISO_8859_1);
    }

    private static HttpResult httpsRequest(SSLContext trustCtx, String url, String method, byte[] body) throws IOException {
        return httpsRequest(trustCtx, url, method, body, null);
    }

    private static HttpResult httpsRequest(SSLContext trustCtx, String url, String method, byte[] body, String cookie) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) URI.create(url).toURL().openConnection();
        conn.setConnectTimeout(10_000);
        conn.setReadTimeout(15_000);
        if (conn instanceof HttpsURLConnection https) {
            https.setSSLSocketFactory(trustCtx.getSocketFactory());
            https.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());
        }
        conn.setInstanceFollowRedirects(false);
        conn.setRequestMethod(method);
        if (cookie != null) {
            conn.setRequestProperty("Cookie", cookie);
        }
        if (body != null) {
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(body.length);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body);
            }
        }
        int status = conn.getResponseCode();
        InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        byte[] respBody = stream != null ? stream.readAllBytes() : new byte[0];
        Map<String, List<String>> headers = conn.getHeaderFields();
        conn.disconnect();
        return new HttpResult(status, headers, respBody);
    }

    private static SSLSocket openRawClient(SSLContext trustCtx, int port) throws IOException {
        SSLSocket s = (SSLSocket) trustCtx.getSocketFactory().createSocket("127.0.0.1", port);
        s.setSoTimeout(10_000);
        s.startHandshake();
        return s;
    }

    private static RawResponse rawRoundTrip(SSLContext trustCtx, int port, String request, boolean readToEof) throws IOException {
        try (SSLSocket socket = openRawClient(trustCtx, port)) {
            socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            return readRawResponse(socket.getInputStream(), false, readToEof);
        }
    }

    private static RawResponse readRawResponse(InputStream in, boolean headOnly, boolean readToEof) throws IOException {
        String statusLine = HttpCodec.readLine(in, new int[]{65536}, 32768);
        assertNotNull(statusLine, "应能读到后端/代理状态行");
        List<Header> headers = HttpCodec.readHeaders(in, new int[]{65536});
        int code = Integer.parseInt(statusLine.substring(9, 12));
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        if (!headOnly && !(code >= 100 && code < 200) && code != 204 && code != 304) {
            String te = HttpCodec.firstValue(headers, "Transfer-Encoding");
            if (te != null && te.toLowerCase(Locale.ROOT).contains("chunked")) {
                HttpCodec.copyChunkedDecoded(in, bos);
            } else {
                long cl = HttpCodec.parseContentLength(headers);
                if (cl >= 0) {
                    HttpCodec.copyFixed(in, bos, cl);
                } else if (readToEof) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        bos.write(buf, 0, n);
                    }
                }
            }
        }
        return new RawResponse(statusLine, code, headers, bos.toByteArray());
    }

    private static SSLContext clientContextTrusting(Path certPem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert;
        try (InputStream in = Files.newInputStream(certPem)) {
            cert = (X509Certificate) cf.generateCertificate(in);
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setCertificateEntry("server", cert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    private static List<String> headerValues(Map<String, List<String>> map, String name) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : map.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null) {
                out.addAll(e.getValue());
            }
        }
        return out;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
