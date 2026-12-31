# HTTPSAgentProxy

基于 Java 17 和 Netty 的 HTTPS 反向代理，支持静态网页伪装、安全入口、令牌认证、独立静态上游和流式转发。

## 主要功能

- HTTPS 反向代理：支持 HTTP/1.0、HTTP/1.1、Keep-Alive、Chunked、Expect: 100-continue 和 WebSocket Upgrade。
- 后端连接池：独立请求交换、背压、读写超时、连接复用和优雅停机。
- 静态伪装：默认发布 `web` 目录，未授权请求不会访问主后端。
- 独立静态上游：可将认证前请求反向代理到真实 Nginx 等独立 HTTP 静态服务器。
- 两种安全模式：
  - `entry`：仅安全入口及其子路径进入主后端，转发时移除入口前缀。
  - `auth`：输入共享令牌后创建独立随机会话，之后按原路径访问主后端。
- 会话隔离：每次登录生成随机会话，支持独立退出和过期清理，不共享请求、响应或认证状态。
- 静态文件语义：支持 ETag、Last-Modified、304、单段/多段 Range、HEAD 和目录跳转。
- 有界多段 Range：流式 multipart 输出，限制范围数量和累计大小，避免未授权内存耗尽。
- 可选 JS 地址重写：仅重写配置后端及回环别名，支持 gzip/deflate；默认关闭。
- 证书管理：支持自签名证书、JKS、PKCS12、PEM 和证书链。
- 证书隐私：自动生成证书不会收集真实计算机名或网卡地址。

## 环境要求

- JDK 17 或更高版本
- Maven 3.9 或兼容版本

## 构建

```bash
mvn clean package
```

构建产物：

```text
target/HTTPSAgentProxy-1.1.jar
```

该 JAR 已通过 Maven Shade Plugin 打包运行依赖，可以直接执行。

## 启动

查看帮助：

```bash
java -jar target/HTTPSAgentProxy-1.1.jar --help
```

使用默认配置文件启动：

```bash
java -jar target/HTTPSAgentProxy-1.1.jar
```

默认读取当前目录的 `config.properties`。文件不存在时，程序会从内置模板生成。

也可以指定配置文件路径：

```bash
java -jar target/HTTPSAgentProxy-1.1.jar /path/to/proxy.properties
```

Windows 示例：

```powershell
java -jar .\target\HTTPSAgentProxy-1.1.jar D:\config\proxy.properties
```

## 最小配置

```properties
listen.host=127.0.0.1
listen.port=8443

target.host=127.0.0.1
target.port=8080

keystore.path=certs/server.p12
keystore.password=changeit

camouflage.enabled=false
```

生产环境必须修改证书库密码，并妥善保护配置和私钥文件。

## 静态伪装与安全入口

### 入口模式

```properties
camouflage.enabled=true
camouflage.mode=entry
camouflage.web.root=web
camouflage.entry.path=/replace-with-a-random-entry
```

- 普通请求只访问伪装静态站点。
- 只有安全入口及其子路径会进入主后端。
- 转发到主后端时会移除安全入口前缀。
- 安全入口不能替代后端自身的身份认证。

### 令牌认证模式

```properties
camouflage.enabled=true
camouflage.mode=auth
camouflage.entry.path=/replace-with-a-random-entry
camouflage.auth.token=replace-with-a-long-random-token
camouflage.auth.session.hours=12
```

- 令牌最低长度为 8 个字符，生产环境建议使用高强度随机的 32 字符以上令牌。
- 访问安全入口后输入令牌，成功后创建独立会话。
- 会话 Cookie 使用 `Secure`、`HttpOnly`、`SameSite=Strict`。
- 不同浏览器通常拥有不同会话；同一浏览器的普通窗口通常共享 Cookie。
- 会话只保存在内存中，代理重启后需要重新登录。
- 不要把真实令牌提交到版本库。

### Host 白名单

入口模式和令牌认证模式都可以只向指定 `Host` 开放：

```properties
camouflage.entry.hosts=panel.example.com,127.0.0.1,[::1]
```

- 多个值使用英文逗号分隔，支持精确域名、IPv4 和 IPv6，不支持通配符。
- 配置值不能带端口；匹配客户端 `Host` 时忽略端口、域名大小写和末尾根点。
- 未匹配、缺失或重复的 `Host` 不会显示令牌入口，也不会进入主后端，只会走静态伪装。
- 留空表示不限制 `Host`，保持原有行为。
- 这里只检查 HTTP `Host`，不检查 TLS SNI，也尚未按域名选择不同后端。
- `Host` 可以由客户端伪造，此功能用于入口隐藏和路由隔离，不能替代令牌及后端自身认证。

## 独立静态上游

默认使用本地静态文件：

```properties
camouflage.static.mode=local
```

如需由真实 Nginx 等静态服务器处理认证前请求：

```properties
camouflage.static.mode=proxy
camouflage.static.target.host=127.0.0.1
camouflage.static.target.port=8081
```

该功能采用后台反向代理，不会向浏览器返回 302。静态目标与主后端使用独立连接池：

- 未认证请求访问静态上游。
- 登录页、认证状态页和退出操作仍由本程序处理。
- 安全入口或认证成功后的请求只访问主后端。
- 静态上游当前仅支持固定的普通 HTTP 地址，不支持 HTTPS 或动态目标。

## JS 地址重写

仅入口模式可启用：

```properties
camouflage.rewrite.js=true
```

该功能会把后端 JavaScript 中指向配置后端或回环别名的绝对地址改为当前访问地址和安全入口。它会解压、重写并重新压缩 gzip/deflate 响应。

默认关闭，令牌认证模式不需要也不能启用此功能。

## 证书配置与隐私

自动生成证书默认只包含以下 SAN：

```text
DNS:localhost
IP:127.0.0.1
IP:::1
```

不会自动读取真实计算机名或网卡 IP。RSA 密钥和证书序列号使用安全随机数生成。

从其他主机访问并启用严格主机名校验时，需要显式配置实际访问域名或 IP：

```properties
cert.cn=proxy.example.com
cert.san=proxy.example.com
```

显式配置的域名或 IP 会出现在证书中，这是 TLS 身份验证的正常要求。

如需重新生成已有证书：

```properties
cert.regen=true
```

启动一次后应改回 `false`。重新生成会覆盖对应证书库和导出的 PEM 文件，并产生新的私钥；如需保留旧私钥，请提前备份。

生产环境也可以使用自己的证书：

```properties
cert.path=certs/server.crt
key.path=certs/server.key
```

支持 PKCS#8、PKCS#1、SEC1 EC、加密 PKCS#8 私钥及 PEM 证书链。

## 测试

```bash
mvn test
```

测试覆盖配置解析、证书生成与导入、HTTP 编解码、静态伪装、Range、认证会话、并发隔离、静态上游、WebSocket 和 HTTPS 集成行为。

## 配置参考

完整配置模板位于：

```text
src/main/resources/config.properties
```

程序首次启动时也会在当前目录生成 `config.properties`。可通过 `--help` 查看主要配置说明。

## 安全注意事项

- 自签名证书不等于受信任 CA 证书，生产环境应使用合适的证书和私钥保护策略。
- 不要提交生产令牌、证书库密码或私钥。
- 安全入口和共享令牌不能替代主后端自身的权限控制。
- 静态上游与主后端应是固定、可信的内网服务，避免把代理暴露为开放转发入口。
- 对外暴露前请检查监听地址、防火墙、证书、日志和访问令牌配置。

## 许可证

本项目使用 [MIT License](LICENSE)。
