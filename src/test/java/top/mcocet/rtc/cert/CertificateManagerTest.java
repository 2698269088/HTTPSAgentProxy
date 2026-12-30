package top.mcocet.rtc.cert;

import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.mcocet.rtc.config.ProxyConfig;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class CertificateManagerTest {

    @TempDir
    Path tempDir;

    private final CertificateManager manager = new CertificateManager();

    @BeforeAll
    static void registerBc() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    void generatesSelfSignedExportsPemAndReusesOnNextStart() throws Exception {
        Path p12 = tempDir.resolve("nested/server.p12");
        ProxyConfig cfg = ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(),
                "--keystore-password", "secret123",
                "--cn", "proxy.test.local",
                "--san", "proxy.test.local,alt.example.com,10.20.30.40"
        });

        SSLContext ctx1 = manager.createSslContext(cfg);
        assertNotNull(ctx1);
        Path crt = cfg.exportedCertPemPath();
        Path key = cfg.exportedKeyPemPath();
        assertTrue(Files.exists(p12));
        assertTrue(Files.exists(crt));
        assertTrue(Files.exists(key));
        assertTrue(Files.readString(key, StandardCharsets.US_ASCII).contains("PRIVATE KEY"));

        X509Certificate cert1 = loadSingleCert(p12, "PKCS12", "secret123");
        cert1.verify(cert1.getPublicKey());
        cert1.checkValidity();
        assertTrue(cert1.getSubjectX500Principal().getName().contains("proxy.test.local"));

        String sans = cert1.getSubjectAlternativeNames().toString();
        assertTrue(sans.contains("proxy.test.local"), "SAN 应包含自定义域名: " + sans);
        assertTrue(sans.contains("alt.example.com"), "SAN 应包含额外域名: " + sans);
        assertTrue(sans.contains("localhost"), "SAN 应包含 localhost: " + sans);
        assertTrue(hasIpSan(cert1, "10.20.30.40"), "SAN 应包含 IP 10.20.30.40: " + sans);
        assertTrue(hasIpSan(cert1, "127.0.0.1"), "SAN 应包含 IP 127.0.0.1: " + sans);

        // 第二次启动（不加 --regen-cert）必须复用原证书，序列号不变
        ProxyConfig reuseCfg = ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(),
                "--keystore-password", "secret123",
                "--cn", "another-cn-should-be-ignored"
        });
        assertFalse(reuseCfg.isAutoGenerateMode());
        manager.createSslContext(reuseCfg);
        X509Certificate cert2 = loadSingleCert(p12, "PKCS12", "secret123");
        assertEquals(cert1.getSerialNumber(), cert2.getSerialNumber());

        // 加 --regen-cert 强制重新生成
        ProxyConfig regenCfg = ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(),
                "--keystore-password", "secret123",
                "--regen-cert"
        });
        assertTrue(regenCfg.isAutoGenerateMode());
        manager.createSslContext(regenCfg);
        X509Certificate cert3 = loadSingleCert(p12, "PKCS12", "secret123");
        assertNotEquals(cert1.getSerialNumber(), cert3.getSerialNumber());
        assertNotEquals(cert1.getPublicKey(), cert3.getPublicKey());
    }

    @Test
    void generatedCertificateDoesNotDiscoverHostNamesOrNetworkAddresses() throws Exception {
        Path p12 = tempDir.resolve("private-san.p12");
        manager.createSslContext(ProxyConfig.parse(new String[]{"--keystore", p12.toString()}));
        X509Certificate cert = loadSingleCert(p12, "PKCS12", "changeit");
        var sans = cert.getSubjectAlternativeNames();
        assertNotNull(sans);
        assertEquals(3, sans.size(), "默认 SAN 应只有 localhost 和两个回环地址: " + sans);
        for (var san : sans) {
            int type = (Integer) san.get(0);
            String value = (String) san.get(1);
            if (type == 2) {
                assertEquals("localhost", value);
            } else if (type == 7) {
                assertTrue(value.equals("127.0.0.1") || value.equals("0:0:0:0:0:0:0:1"), value);
            } else {
                fail("出现未预期的 SAN 类型: " + san);
            }
        }
    }

    @Test
    void generatesJksWithDistinctKeyPasswordAndLoadsIt() throws Exception {
        Path jks = tempDir.resolve("server.jks");
        ProxyConfig genCfg = ProxyConfig.parse(new String[]{
                "--keystore", jks.toString(),
                "--keystore-password", "storePass1",
                "--key-password", "keyPass2",
                "--alias", "myalias",
                "--key-size", "2048"
        });
        assertEquals("JKS", genCfg.effectiveStoreType());
        manager.createSslContext(genCfg);
        assertTrue(Files.exists(jks));

        KeyStore ks = KeyStore.getInstance("JKS");
        try (InputStream in = Files.newInputStream(jks)) {
            ks.load(in, "storePass1".toCharArray());
        }
        assertTrue(ks.isKeyEntry("myalias"));
        assertNotNull(ks.getKey("myalias", "keyPass2".toCharArray()));

        ProxyConfig loadCfg = ProxyConfig.parse(new String[]{
                "--keystore", jks.toString(),
                "--keystore-password", "storePass1",
                "--key-password", "keyPass2",
                "--alias", "myalias"
        });
        assertNotNull(manager.createSslContext(loadCfg));

        // 指定不存在的别名应给出明确错误
        ProxyConfig badAlias = ProxyConfig.parse(new String[]{
                "--keystore", jks.toString(),
                "--keystore-password", "storePass1",
                "--key-password", "keyPass2",
                "--alias", "not-exist"
        });
        assertThrows(GeneralSecurityException.class, () -> manager.createSslContext(badAlias));
    }

    @Test
    void wrongKeystorePasswordAndPemAsKeystoreGiveClearErrors() throws Exception {
        Path p12 = tempDir.resolve("pw.p12");
        manager.createSslContext(ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(), "--keystore-password", "rightPass"
        }));
        ProxyConfig bad = ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(), "--keystore-password", "wrongPass"
        });
        Exception ex = assertThrows(Exception.class, () -> manager.createSslContext(bad));
        assertNotNull(ex.getMessage());
        assertTrue(ex.getMessage().contains("密码"), "错误信息应提示密码问题: " + ex.getMessage());

        // 误把 PEM 证书文件传给 --keystore
        Path pemFile = tempDir.resolve("cert-only.crt");
        Files.writeString(pemFile, pemWrap("CERTIFICATE", loadSingleCert(p12, "PKCS12", "rightPass").getEncoded()),
                StandardCharsets.US_ASCII);
        Exception pemEx = assertThrows(Exception.class, () -> manager.createSslContext(
                ProxyConfig.parse(new String[]{"--keystore", pemFile.toString(), "--storepass", "rightPass"})));
        assertTrue(pemEx.getMessage().contains("cert.path"), "应提示改用 cert.path/key.path: " + pemEx.getMessage());
    }

    @Test
    void pemImportSupportsPkcs8Pkcs1AndEncryptedPkcs8() throws Exception {
        Path p12 = tempDir.resolve("src.p12");
        manager.createSslContext(ProxyConfig.parse(new String[]{
                "--keystore", p12.toString(), "--keystore-password", "srcpass12"
        }));
        KeyStore srcKs = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(p12)) {
            srcKs.load(in, "srcpass12".toCharArray());
        }
        PrivateKey privateKey = (PrivateKey) srcKs.getKey("server", "srcpass12".toCharArray());
        Certificate cert = srcKs.getCertificate("server");
        Path certPem = tempDir.resolve("import.crt");
        Files.writeString(certPem, certPem(cert), StandardCharsets.US_ASCII);

        // 1) PKCS#8 明文私钥
        Path pkcs8Key = tempDir.resolve("pkcs8.key");
        Files.writeString(pkcs8Key, pemWrap("PRIVATE KEY", privateKey.getEncoded()), StandardCharsets.US_ASCII);
        assertNotNull(manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", certPem.toString(), "--key", pkcs8Key.toString()
        })));

        // 2) PKCS#1 RSA PRIVATE KEY
        assertInstanceOf(RSAPrivateCrtKey.class, privateKey);
        RSAPrivateCrtKey rsa = (RSAPrivateCrtKey) privateKey;
        RSAPrivateKey pkcs1Asn1 = new RSAPrivateKey(
                rsa.getModulus(), rsa.getPublicExponent(), rsa.getPrivateExponent(),
                rsa.getPrimeP(), rsa.getPrimeQ(), rsa.getPrimeExponentP(), rsa.getPrimeExponentQ(), rsa.getCrtCoefficient());
        Path pkcs1Key = tempDir.resolve("pkcs1.key");
        Files.writeString(pkcs1Key, pemWrap("RSA PRIVATE KEY", pkcs1Asn1.getEncoded()), StandardCharsets.US_ASCII);
        assertNotNull(manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", certPem.toString(), "--key", pkcs1Key.toString()
        })));

        // 3) 加密 PKCS#8 ENCRYPTED PRIVATE KEY
        char[] encPass = "pemEncPass!".toCharArray();
        var encryptor = new JceOpenSSLPKCS8EncryptorBuilder(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_aes256_CBC)
                .setProvider("BC")
                .setPassword(encPass)
                .build();
        Path encKey = tempDir.resolve("encrypted.key");
        try (JcaPEMWriter writer = new JcaPEMWriter(Files.newBufferedWriter(encKey, StandardCharsets.US_ASCII))) {
            writer.writeObject(new JcaPKCS8Generator(privateKey, encryptor));
        }
        assertTrue(Files.readString(encKey).contains("BEGIN ENCRYPTED PRIVATE KEY"));

        assertThrows(Exception.class, () -> manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", certPem.toString(), "--key", encKey.toString()
        })));
        assertNotNull(manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", certPem.toString(), "--key", encKey.toString(), "--key-password", new String(encPass)
        })));
        assertThrows(GeneralSecurityException.class, () -> manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", certPem.toString(), "--key", encKey.toString(), "--key-password", "bad-password"
        })));
    }

    @Test
    void pemImportOrdersLeafCertificateFirstAndHandshakesWithCaChain() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair caKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date notBefore = new Date(System.currentTimeMillis() - 60_000);
        Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);

        X500Name caName = new X500Name("CN=Test Root CA");
        JcaX509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(1001), notBefore, notAfter, caName, caKp.getPublic());
        caBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        ContentSigner caSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKp.getPrivate());
        X509Certificate caCert = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(caBuilder.build(caSigner));

        X500Name leafName = new X500Name("CN=localhost");
        JcaX509v3CertificateBuilder leafBuilder = new JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(1002), notBefore, notAfter, leafName, leafKp.getPublic());
        leafBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        leafBuilder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
        ContentSigner leafSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKp.getPrivate());
        X509Certificate leafCert = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(leafBuilder.build(leafSigner));

        // 故意把 CA 放在前面、叶子证书放在后面（逆序链），orderChain 应按私钥匹配把叶子放到首位
        Path chainPem = tempDir.resolve("chain.pem");
        Files.writeString(chainPem, certPem(caCert) + certPem(leafCert), StandardCharsets.US_ASCII);
        Path keyPem = tempDir.resolve("chain.key");
        Files.writeString(keyPem, pemWrap("PRIVATE KEY", leafKp.getPrivate().getEncoded()), StandardCharsets.US_ASCII);

        SSLContext serverCtx = manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", chainPem.toString(), "--key", keyPem.toString()
        }));

        KeyStore trustKs = KeyStore.getInstance("PKCS12");
        trustKs.load(null, null);
        trustKs.setCertificateEntry("ca", caCert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustKs);
        SSLContext clientCtx = SSLContext.getInstance("TLS");
        clientCtx.init(null, tmf.getTrustManagers(), new SecureRandom());

        try (SSLServerSocket serverSocket = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
            serverSocket.setSoTimeout(5000);
            ExecutorService pool = Executors.newSingleThreadExecutor();
            try {
                Future<List<Certificate>> serverLocalChain = pool.submit(() -> {
                    try (SSLSocket s = (SSLSocket) serverSocket.accept()) {
                        s.setSoTimeout(5000);
                        s.startHandshake();
                        return List.of(s.getSession().getLocalCertificates());
                    }
                });

                try (SSLSocket client = (SSLSocket) clientCtx.getSocketFactory()
                        .createSocket("127.0.0.1", serverSocket.getLocalPort())) {
                    client.setSoTimeout(5000);
                    client.startHandshake();
                    Certificate[] peerCerts = client.getSession().getPeerCertificates();
                    assertEquals(2, peerCerts.length, "应向客户端发送完整证书链");
                    assertEquals(leafCert.getSerialNumber(), ((X509Certificate) peerCerts[0]).getSerialNumber(),
                            "链首必须是叶子证书");
                    assertEquals(caCert.getSerialNumber(), ((X509Certificate) peerCerts[1]).getSerialNumber(),
                            "链尾必须是 CA 证书");
                    assertTrue(client.getSession().getProtocol().startsWith("TLS"));
                }

                List<Certificate> localChain = serverLocalChain.get(5, TimeUnit.SECONDS);
                assertEquals(leafCert.getSerialNumber(), ((X509Certificate) localChain.get(0)).getSerialNumber());
                assertEquals(caCert.getSerialNumber(), ((X509Certificate) localChain.get(1)).getSerialNumber());
            } finally {
                pool.shutdownNow();
            }
        }
    }

    @Test
    void rejectsLegacyOpenSslEncryptedKeyWithHelpfulMessage() throws Exception {
        Path p12 = tempDir.resolve("legacy.p12");
        manager.createSslContext(ProxyConfig.parse(new String[]{"--keystore", p12.toString()}));
        Path crt = tempDir.resolve("legacy.crt");
        Path legacyKey = tempDir.resolve("legacy.key");
        Certificate cert;
        try (InputStream in = Files.newInputStream(p12)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, "changeit".toCharArray());
            cert = ks.getCertificate("server");
        }
        Files.writeString(crt, certPem(cert), StandardCharsets.US_ASCII);
        Files.writeString(legacyKey, "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
                + "DEK-Info: DES-EDE3-CBC,ABCD\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", StandardCharsets.US_ASCII);

        Exception ex = assertThrows(Exception.class, () -> manager.createSslContext(ProxyConfig.parse(new String[]{
                "--cert", crt.toString(), "--key", legacyKey.toString()
        })));
        assertTrue(ex.getMessage().contains("openssl pkcs8"));
    }

    private static X509Certificate loadSingleCert(Path path, String type, String pass) throws Exception {
        KeyStore ks = KeyStore.getInstance(type);
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass.toCharArray());
        }
        return (X509Certificate) ks.getCertificate("server");
    }

    private static boolean hasIpSan(X509Certificate cert, String expectedIp) throws Exception {
        var sans = cert.getSubjectAlternativeNames();
        if (sans == null) {
            return false;
        }
        byte[] expectedBytes = InetAddress.getByName(expectedIp).getAddress();
        for (List<?> item : sans) {
            if (((Integer) item.get(0)) == 7) {
                Object val = item.get(1);
                if (val instanceof byte[] b && java.util.Arrays.equals(b, expectedBytes)) {
                    return true;
                }
                if (val instanceof String s && s.equals(expectedIp)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String certPem(Certificate cert) throws Exception {
        return pemWrap("CERTIFICATE", cert.getEncoded());
    }

    private static String pemWrap(String type, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\r', '\n'}).encodeToString(der);
        return "-----BEGIN " + type + "-----\r\n" + b64 + "\r\n-----END " + type + "-----\r\n";
    }
}
