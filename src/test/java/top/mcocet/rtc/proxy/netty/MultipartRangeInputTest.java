package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class MultipartRangeInputTest {
    @TempDir
    Path tempDir;

    @Test
    void streamsMultipartRangesWithoutAggregatingTheWholeFile() throws Exception {
        Path file = tempDir.resolve("sample.txt");
        Files.write(file, "0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
        long[][] ranges = {{0, 3}, {4, 7}, {12, 15}};
        String boundary = "test-boundary";
        long contentLength = MultipartRangeInput.contentLength("text/plain", 16, ranges, boundary);
        assertTrue(contentLength > 0);

        MultipartRangeInput input = new MultipartRangeInput(file, "text/plain", 16, ranges, boundary, 3, contentLength);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            while (!input.isEndOfInput()) {
                ByteBuf chunk = input.readChunk(ByteBufAllocator.DEFAULT);
                if (chunk != null) {
                    try {
                        output.writeBytes(io.netty.buffer.ByteBufUtil.getBytes(chunk, chunk.readerIndex(), chunk.readableBytes()));
                    } finally {
                        chunk.release();
                    }
                }
            }
        } finally {
            input.close();
        }

        String expected = "\r\n--test-boundary\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-3/16\r\n\r\n0123"
                + "\r\n--test-boundary\r\nContent-Type: text/plain\r\nContent-Range: bytes 4-7/16\r\n\r\n4567"
                + "\r\n--test-boundary\r\nContent-Type: text/plain\r\nContent-Range: bytes 12-15/16\r\n\r\ncdef"
                + "\r\n--test-boundary--\r\n";
        assertEquals(expected, output.toString(StandardCharsets.US_ASCII));
        assertEquals(contentLength, output.size());
        assertEquals(contentLength, input.progress());
    }

    @Test
    void rejectsExcessiveRangeCountAndAggregateOutputBeforeReading() {
        long[][] tooMany = new long[MultipartRangeInput.MAX_RANGES + 1][2];
        for (long[] range : tooMany) {
            range[1] = 0;
        }
        assertEquals(-1L, MultipartRangeInput.contentLength("text/plain", 16, tooMany, "boundary"));

        long rangeSize = 8L * 1024 * 1024;
        long[][] tooLarge = new long[MultipartRangeInput.MAX_RANGES][2];
        for (long[] range : tooLarge) {
            range[1] = rangeSize - 1;
        }
        assertEquals(-1L, MultipartRangeInput.contentLength("text/plain", rangeSize, tooLarge, "boundary"));
    }
}
