package top.mcocet.rtc.http;

/**
 * 单个 HTTP 头字段，保留原始顺序与重复字段（例如多个 Set-Cookie）。
 */
public record Header(String name, String value) {
}
