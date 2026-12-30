package top.mcocet.rtc.http;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class HttpCodecTest {

    private static List<Header> parseHeaders(String raw) throws IOException {
        return HttpCodec.readHeaders(new ByteArrayInputStream(raw.getBytes(StandardCharsets.ISO_8859_1)), new int[]{65536});
    }

    @Test
    void preservesDuplicateHeadersAndOrder() throws IOException {
        List<Header> headers = parseHeaders("Set-Cookie: a=1\r\nHost: example.com\r\nSet-Cookie: b=2\r\n\r\n");
        assertEquals(3, headers.size());
        assertEquals(List.of("a=1", "b=2"), HttpCodec.allValues(headers, "set-cookie"));
        assertEquals("example.com", HttpCodec.firstValue(headers, "HOST"));
    }

    @Test
    void rejectsSmugglingAndMalformedHeaders() {
        assertThrows(HttpCodec.HttpException.class, () -> parseHeaders("Content-Length : 5\r\n\r\n"));
        assertThrows(HttpCodec.HttpException.class, () -> parseHeaders("Folded: a\r\n b\r\n\r\n"));
        assertThrows(HttpCodec.HttpException.class, () -> parseHeaders("NoColonHere\r\n\r\n"));
        assertThrows(HttpCodec.HttpException.class, () -> HttpCodec.parseContentLength(
                List.of(new Header("Content-Length", "5"), new Header("Content-Length", "6"))));
        assertThrows(HttpCodec.HttpException.class, () -> HttpCodec.isChunkedRequest(
                List.of(new Header("Transfer-Encoding", "chunked"), new Header("Content-Length", "5"))));
    }

    @Test
    void contentLengthAcceptsIdenticalDuplicates() throws IOException {
        long len = HttpCodec.parseContentLength(List.of(new Header("Content-Length", "10"), new Header("Content-Length", "10")));
        assertEquals(10, len);
        assertEquals(-1, HttpCodec.parseContentLength(List.of(new Header("Host", "a"))));
    }

    @Test
    void chunkedCopyAndDecodeWorkCorrectly() throws IOException {
        String chunked = "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        ByteArrayOutputStream passThrough = new ByteArrayOutputStream();
        HttpCodec.copyChunked(new ByteArrayInputStream(chunked.getBytes(StandardCharsets.ISO_8859_1)), passThrough);
        assertTrue(passThrough.toString(StandardCharsets.ISO_8859_1).startsWith("5\r\nhello\r\n6\r\n world\r\n0\r\n"));
        assertTrue(passThrough.toString(StandardCharsets.ISO_8859_1).endsWith("0\r\nX-Trailer: ok\r\n\r\n"));

        ByteArrayOutputStream decoded = new ByteArrayOutputStream();
        HttpCodec.copyChunkedDecoded(new ByteArrayInputStream(chunked.getBytes(StandardCharsets.ISO_8859_1)), decoded);
        assertEquals("hello world", decoded.toString(StandardCharsets.ISO_8859_1));
    }

    @Test
    void hopByHopIncludesConnectionNominatedHeaders() {
        assertTrue(HttpCodec.isHopByHop("Connection", HttpCodec.connectionTokens(List.of(new Header("Connection", "X-Custom, keep-alive")))));
        assertTrue(HttpCodec.isHopByHop("x-custom", HttpCodec.connectionTokens(List.of(new Header("Connection", "X-Custom")))));
        assertTrue(HttpCodec.isHopByHop("Transfer-Encoding", java.util.Set.of()));
        assertFalse(HttpCodec.isHopByHop("Content-Type", java.util.Set.of()));
    }
}
