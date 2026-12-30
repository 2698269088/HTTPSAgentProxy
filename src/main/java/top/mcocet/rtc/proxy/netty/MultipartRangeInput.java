package top.mcocet.rtc.proxy.netty;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.stream.ChunkedInput;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

final class MultipartRangeInput implements ChunkedInput<ByteBuf> {
   static final int MAX_RANGES = 16;
   static final long MAX_OUTPUT_BYTES = 64L * 1024 * 1024;

   private final RandomAccessFile file;
   private final long[][] ranges;
   private final String contentType;
   private final long fileSize;
   private final String boundary;
   private final int chunkSize;
   private final long contentLength;
   private int rangeIndex;
   private boolean headerPending = true;
   private long remaining;
   private long position;
   private long progress;
   private boolean endSent;
   private boolean closed;

   MultipartRangeInput(Path file, String contentType, long fileSize, long[][] ranges, String boundary,
                       int chunkSize, long contentLength) throws IOException {
      this.file = new RandomAccessFile(file.toFile(), "r");
      this.contentType = contentType;
      this.fileSize = fileSize;
      this.ranges = ranges;
      this.boundary = boundary;
      this.chunkSize = chunkSize;
      this.contentLength = contentLength;
   }

   static long contentLength(String contentType, long fileSize, long[][] ranges, String boundary) {
      if (ranges.length > MAX_RANGES) {
         return -1L;
      }
      long total = 0L;
      try {
         for (long[] range : ranges) {
            long start = range[0];
            long end = range[1];
            if (start < 0 || end < start || end >= fileSize) {
               return -1L;
            }
            total = Math.addExact(total, partHead(contentType, fileSize, boundary, range).getBytes(StandardCharsets.ISO_8859_1).length);
            total = Math.addExact(total, end - start + 1);
            if (total > MAX_OUTPUT_BYTES) {
               return -1L;
            }
         }
         total = Math.addExact(total, ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.ISO_8859_1).length);
      } catch (ArithmeticException e) {
         return -1L;
      }
      return total <= MAX_OUTPUT_BYTES ? total : -1L;
   }

   @Override
   public boolean isEndOfInput() {
      return this.closed || this.endSent;
   }

   @Override
   public void close() throws IOException {
      if (!this.closed) {
         this.closed = true;
         this.file.close();
      }
   }

   @Override
   public ByteBuf readChunk(ChannelHandlerContext ctx) throws IOException {
      return this.readChunk(ctx.alloc());
   }

   @Override
   public ByteBuf readChunk(ByteBufAllocator allocator) throws IOException {
      if (this.closed || this.endSent) {
         return null;
      }
      if (this.rangeIndex >= this.ranges.length) {
         this.endSent = true;
         return this.emit(("\r\n--" + this.boundary + "--\r\n").getBytes(StandardCharsets.ISO_8859_1));
      }

      if (this.headerPending) {
         this.headerPending = false;
         long[] range = this.ranges[this.rangeIndex];
         this.position = range[0];
         this.remaining = range[1] - range[0] + 1;
         return this.emit(partHead(this.contentType, this.fileSize, this.boundary, range).getBytes(StandardCharsets.ISO_8859_1));
      }

      int length = (int)Math.min(this.chunkSize, this.remaining);
      byte[] data = new byte[length];
      this.file.seek(this.position);
      this.file.readFully(data);
      this.position += length;
      this.remaining -= length;
      if (this.remaining == 0L) {
         this.rangeIndex++;
         this.headerPending = true;
      }
      return this.emit(data);
   }

   private ByteBuf emit(byte[] data) {
      this.progress += data.length;
      return Unpooled.wrappedBuffer(data);
   }

   @Override
   public long length() {
      return this.contentLength;
   }

   @Override
   public long progress() {
      return this.progress;
   }

   private static String partHead(String contentType, long fileSize, String boundary, long[] range) {
      return "\r\n--" + boundary + "\r\nContent-Type: " + contentType
            + "\r\nContent-Range: bytes " + range[0] + "-" + range[1] + "/" + fileSize + "\r\n\r\n";
   }
}
