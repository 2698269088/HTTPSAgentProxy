package top.mcocet.rtc.http;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 轻量、严格且流式的 HTTP/1.x 编解码工具。
 * 不依赖 BufferedReader，避免预读请求体或 WebSocket 帧造成字节丢失。
 */
public final class HttpCodec {
    private static final int MAX_HEADERS_COUNT = 200;
    private static final int COPY_BUFFER_SIZE = 16 * 1024;

    private static final Set<String> HOP_BY_HOP = Set.of(
            "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
            "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"
    );

    private static final Set<String> TCHAR_EXTRA = Set.of(
            "!", "#", "$", "%", "&", "'", "*", "+", "-", ".", "^", "_", "`", "|", "~"
    );

    private static final Map<Integer, String> REASONS = Map.ofEntries(
            Map.entry(100, "Continue"), Map.entry(101, "Switching Protocols"), Map.entry(103, "Early Hints"),
            Map.entry(200, "OK"), Map.entry(201, "Created"), Map.entry(202, "Accepted"),
            Map.entry(204, "No Content"), Map.entry(206, "Partial Content"),
            Map.entry(301, "Moved Permanently"), Map.entry(302, "Found"), Map.entry(303, "See Other"),
            Map.entry(304, "Not Modified"), Map.entry(307, "Temporary Redirect"), Map.entry(308, "Permanent Redirect"),
            Map.entry(400, "Bad Request"), Map.entry(401, "Unauthorized"), Map.entry(403, "Forbidden"),
            Map.entry(404, "Not Found"), Map.entry(405, "Method Not Allowed"), Map.entry(406, "Not Acceptable"),
            Map.entry(408, "Request Timeout"), Map.entry(409, "Conflict"), Map.entry(413, "Payload Too Large"),
            Map.entry(414, "URI Too Long"), Map.entry(417, "Expectation Failed"), Map.entry(422, "Unprocessable Entity"),
            Map.entry(426, "Upgrade Required"), Map.entry(431, "Request Header Fields Too Large"),
            Map.entry(500, "Internal Server Error"), Map.entry(501, "Not Implemented"), Map.entry(502, "Bad Gateway"),
            Map.entry(503, "Service Unavailable"), Map.entry(504, "Gateway Timeout"), Map.entry(505, "HTTP Version Not Supported")
    );

    private HttpCodec() {
    }

    public static final class HttpException extends IOException {
        private final int status;
        private final String reason;

        public HttpException(int status, String reason, String detail) {
            super(detail != null ? detail : reason);
            this.status = status;
            this.reason = reason;
        }

        public int getStatus() {
            return status;
        }

        public String getReason() {
            return reason;
        }
    }

    private static final class LineBuffer extends ByteArrayOutputStream {
        String toLineString() {
            int len = (count > 0 && buf[count - 1] == '\r') ? count - 1 : count;
            return new String(buf, 0, len, StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * 读取一行（以 LF 或 CRLF 结束，返回时不含换行符）。
     * 如果在行首遇到 EOF 返回 null；如果在一行中间遇到 EOF 抛出 EOFException。
     */
    public static String readLine(InputStream in, int[] byteBudget, int maxLineLength) throws IOException {
        LineBuffer buf = new LineBuffer();
        while (true) {
            int b = in.read();
            if (b == -1) {
                if (buf.size() == 0) {
                    return null;
                }
                throw new EOFException("HTTP 行未结束连接即被关闭");
            }
            if (byteBudget != null) {
                byteBudget[0]--;
                if (byteBudget[0] < 0) {
                    throw new HttpException(431, "Request Header Fields Too Large", "HTTP 头部总大小超出限制");
                }
            }
            if (b == '\n') {
                String line = buf.toLineString();
                if (line.indexOf('\r') >= 0 || line.indexOf('\0') >= 0) {
                    throw new HttpException(400, "Bad Request", "HTTP 行包含非法控制字符");
                }
                return line;
            }
            buf.write(b);
            if (buf.size() > maxLineLength) {
                throw new HttpException(431, "Request Header Fields Too Large", "HTTP 单行头部超出长度限制");
            }
        }
    }

    public static List<Header> readHeaders(InputStream in, int[] byteBudget) throws IOException {
        List<Header> headers = new ArrayList<>();
        while (true) {
            String line = readLine(in, byteBudget, 32 * 1024);
            if (line == null) {
                throw new EOFException("HTTP 头部未结束连接即被关闭");
            }
            if (line.isEmpty()) {
                break;
            }
            char first = line.charAt(0);
            if (first == ' ' || first == '\t') {
                throw new HttpException(400, "Bad Request", "不支持已废弃的头部折行 (obs-fold)");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new HttpException(400, "Bad Request", "HTTP 头缺少有效的字段名或冒号");
            }
            String name = line.substring(0, colon);
            if (!isToken(name)) {
                throw new HttpException(400, "Bad Request", "HTTP 头字段名包含非法字符（如冒号前空格）: " + name);
            }
            String value = stripOws(line.substring(colon + 1));
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if ((c < 32 && c != '\t') || c == 127) {
                    throw new HttpException(400, "Bad Request", "HTTP 头字段值包含非法控制字符");
                }
            }
            headers.add(new Header(name, value));
            if (headers.size() > MAX_HEADERS_COUNT) {
                throw new HttpException(431, "Request Header Fields Too Large", "HTTP 头部字段数量过多");
            }
        }
        return headers;
    }

    public static boolean isToken(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean alphaNum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
            if (!alphaNum && !TCHAR_EXTRA.contains(String.valueOf(c))) {
                return false;
            }
        }
        return true;
    }

    public static String stripOws(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) {
            end--;
        }
        return s.substring(start, end);
    }

    public static String firstValue(List<Header> headers, String name) {
        for (Header h : headers) {
            if (h.name().equalsIgnoreCase(name)) {
                return h.value();
            }
        }
        return null;
    }

    public static List<String> allValues(List<Header> headers, String name) {
        List<String> values = new ArrayList<>();
        for (Header h : headers) {
            if (h.name().equalsIgnoreCase(name)) {
                values.add(h.value());
            }
        }
        return values;
    }

    public static Set<String> connectionTokens(List<Header> headers) {
        Set<String> tokens = new HashSet<>();
        for (Header h : headers) {
            if (h.name().equalsIgnoreCase("Connection")) {
                for (String part : h.value().split(",")) {
                    String token = stripOws(part).toLowerCase(Locale.ROOT);
                    if (!token.isEmpty()) {
                        tokens.add(token);
                    }
                }
            }
        }
        return tokens;
    }

    public static boolean hasToken(List<Header> headers, String headerName, String expectedToken) {
        String expected = expectedToken.toLowerCase(Locale.ROOT);
        for (String value : allValues(headers, headerName)) {
            for (String part : value.split(",")) {
                if (stripOws(part).equalsIgnoreCase(expected)) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean isHopByHop(String name, Set<String> extraConnectionTokens) {
        String lower = name.toLowerCase(Locale.ROOT);
        return HOP_BY_HOP.contains(lower) || extraConnectionTokens.contains(lower);
    }

    /**
     * 解析并校验 Content-Length。不存在时返回 -1；多个不一致或非法值抛出 400。
     */
    public static long parseContentLength(List<Header> headers) throws HttpException {
        boolean found = false;
        long result = 0;
        for (Header h : headers) {
            if (!h.name().equalsIgnoreCase("Content-Length")) {
                continue;
            }
            for (String part : h.value().split(",", -1)) {
                String token = stripOws(part);
                if (token.isEmpty() || token.length() > 18) {
                    throw new HttpException(400, "Bad Request", "Content-Length 格式非法");
                }
                for (int i = 0; i < token.length(); i++) {
                    char c = token.charAt(i);
                    if (c < '0' || c > '9') {
                        throw new HttpException(400, "Bad Request", "Content-Length 包含非数字字符");
                    }
                }
                long value = Long.parseLong(token);
                if (found && value != result) {
                    throw new HttpException(400, "Bad Request", "存在多个不一致的 Content-Length");
                }
                result = value;
                found = true;
            }
        }
        return found ? result : -1;
    }

    /**
     * 校验请求 Transfer-Encoding。返回 true 表示 chunked 编码，false 表示未使用 TE。
     */
    public static boolean isChunkedRequest(List<Header> headers) throws HttpException {
        List<String> teValues = allValues(headers, "Transfer-Encoding");
        if (teValues.isEmpty()) {
            return false;
        }
        String combined = String.join(",", teValues).replace(" ", "").toLowerCase(Locale.ROOT);
        if (combined.equals("chunked")) {
            if (firstValue(headers, "Content-Length") != null) {
                throw new HttpException(400, "Bad Request", "同时包含 Transfer-Encoding 和 Content-Length");
            }
            return true;
        }
        if (combined.endsWith(",chunked")) {
            throw new HttpException(501, "Not Implemented", "不支持非 chunked 的扩展传输编码");
        }
        throw new HttpException(400, "Bad Request", "非法的 Transfer-Encoding");
    }

    /**
     * 精确复制固定字节数；对端提前断开抛出 EOFException。
     */
    public static void copyFixed(InputStream in, OutputStream out, long length) throws IOException {
        byte[] buffer = new byte[COPY_BUFFER_SIZE];
        long remaining = length;
        while (remaining > 0) {
            int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (n < 0) {
                throw new EOFException("传输固定长度数据时连接提前关闭，剩余 " + remaining + " 字节");
            }
            out.write(buffer, 0, n);
            remaining -= n;
        }
        out.flush();
    }

    /**
     * 解析并转发 chunked 流（保留分块流式语义并逐块 flush，兼容 SSE 等场景）。
     * 读到终止块 0 及尾部头字段后立即返回，不会多读后一条响应的数据。
     */
    public static void copyChunked(InputStream in, OutputStream out) throws IOException {
        while (true) {
            int[] budget = {64 * 1024};
            String sizeLine = readLine(in, budget, 8192);
            if (sizeLine == null) {
                throw new EOFException("分块数据在终止块之前结束");
            }
            int semicolon = sizeLine.indexOf(';');
            String hexPart = stripOws(semicolon >= 0 ? sizeLine.substring(0, semicolon) : sizeLine);
            if (hexPart.isEmpty() || hexPart.length() > 15 || !isHex(hexPart)) {
                throw new HttpException(400, "Bad Request", "非法的 chunk 大小: " + sizeLine);
            }
            long size;
            try {
                size = Long.parseLong(hexPart, 16);
            } catch (NumberFormatException e) {
                throw new HttpException(400, "Bad Request", "非法的 chunk 大小: " + sizeLine);
            }

            if (size == 0) {
                out.write("0\r\n".getBytes(StandardCharsets.ISO_8859_1));
                int[] trailerBudget = {64 * 1024};
                while (true) {
                    String trailerLine = readLine(in, trailerBudget, 8192);
                    if (trailerLine == null) {
                        throw new EOFException("读取分块尾部字段时连接中断");
                    }
                    if (trailerLine.isEmpty()) {
                        break;
                    }
                    int colon = trailerLine.indexOf(':');
                    if (colon > 0) {
                        String trailerName = trailerLine.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                        if (!HOP_BY_HOP.contains(trailerName)) {
                            out.write((trailerLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        }
                    }
                }
                out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                return;
            }

            out.write((hexPart + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            byte[] buffer = new byte[COPY_BUFFER_SIZE];
            long remaining = size;
            while (remaining > 0) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if (n < 0) {
                    throw new EOFException("分块数据体提前结束");
                }
                out.write(buffer, 0, n);
                remaining -= n;
            }
            int cr = in.read();
            int lf = in.read();
            if (cr != '\r' || lf != '\n') {
                throw new HttpException(400, "Bad Request", "chunk 数据后缺少 CRLF");
            }
            out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
        }
    }

    /**
     * 读取 chunked 流并解码为原始字节写出（用于向不支持 chunked 的 HTTP/1.0 客户端转发）。
     */
    public static void copyChunkedDecoded(InputStream in, OutputStream out) throws IOException {
        while (true) {
            int[] budget = {64 * 1024};
            String sizeLine = readLine(in, budget, 8192);
            if (sizeLine == null) {
                throw new EOFException("分块数据在终止块之前结束");
            }
            int semicolon = sizeLine.indexOf(';');
            String hexPart = stripOws(semicolon >= 0 ? sizeLine.substring(0, semicolon) : sizeLine);
            if (hexPart.isEmpty() || hexPart.length() > 15 || !isHex(hexPart)) {
                throw new IOException("非法的 chunk 大小: " + sizeLine);
            }
            long size = Long.parseLong(hexPart, 16);
            if (size == 0) {
                int[] trailerBudget = {64 * 1024};
                String line;
                while ((line = readLine(in, trailerBudget, 8192)) != null && !line.isEmpty()) {
                    // 跳过 trailer 字段直到空行
                }
                out.flush();
                return;
            }
            byte[] buffer = new byte[COPY_BUFFER_SIZE];
            long remaining = size;
            while (remaining > 0) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if (n < 0) {
                    throw new EOFException("分块数据体提前结束");
                }
                out.write(buffer, 0, n);
                remaining -= n;
            }
            int cr = in.read();
            int lf = in.read();
            if (cr != '\r' || lf != '\n') {
                throw new IOException("chunk 数据后缺少 CRLF");
            }
            out.flush();
        }
    }

    /**
     * 将直到对端关闭连接为止的响应体按 chunked 重新编码写给客户端，从而保持客户端 Keep-Alive。
     */
    public static void copyAsChunked(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[COPY_BUFFER_SIZE];
        int n;
        while ((n = in.read(buffer, 0, buffer.length)) != -1) {
            if (n == 0) {
                continue;
            }
            out.write((Integer.toHexString(n) + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(buffer, 0, n);
            out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
        }
        out.write("0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    public static void writeHead(OutputStream out, String statusOrRequestLine, List<Header> headers) throws IOException {
        StringBuilder sb = new StringBuilder(256);
        sb.append(statusOrRequestLine).append("\r\n");
        for (Header h : headers) {
            sb.append(h.name()).append(": ").append(h.value()).append("\r\n");
        }
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    public static void sendErrorResponse(OutputStream out, int code, String detail, boolean headOnly) {
        try {
            String reason = defaultReason(code);
            byte[] body = ("HTTP " + code + " " + reason + "\n" + (detail != null ? detail : "") + "\n")
                    .getBytes(StandardCharsets.UTF_8);
            List<Header> headers = Arrays.asList(
                    new Header("Content-Type", "text/plain; charset=utf-8"),
                    new Header("Content-Length", String.valueOf(body.length)),
                    new Header("Connection", "close"),
                    new Header("X-Content-Type-Options", "nosniff")
            );
            writeHead(out, "HTTP/1.1 " + code + " " + reason, headers);
            if (!headOnly) {
                out.write(body);
                out.flush();
            }
        } catch (IOException ignored) {
            // 客户端已断开时忽略写错误
        }
    }

    public static String defaultReason(int code) {
        return REASONS.getOrDefault(code, "Status");
    }

    public static String sanitizeReason(String reason) {
        if (reason == null || reason.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(reason.length());
        for (int i = 0; i < reason.length(); i++) {
            char c = reason.charAt(i);
            sb.append(c >= 32 && c != 127 ? c : ' ');
        }
        return sb.toString();
    }

    private static boolean isHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    }
}
