package top.mcocet.rtc.cert;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509KeyManager;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMException;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.InputDecryptor;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import top.mcocet.rtc.config.ProxyConfig;

public class CertificateManager {
   private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

   public SSLContext createSslContext(ProxyConfig cfg) throws GeneralSecurityException, IOException {
      ensureBouncyCastleProvider();
      LoadedKeys loaded;
      if (cfg.isPemMode()) {
         loaded = this.loadFromPem(cfg);
      } else if (cfg.isAutoGenerateMode()) {
         loaded = this.generateSelfSigned(cfg);
      } else {
         loaded = this.loadFromKeyStore(cfg);
      }

      KeyStore keyStore = loaded.keyStore();
      char[] keyPassword = loaded.keyPassword();
      String selectedAlias = resolveKeyAlias(keyStore, cfg.getAlias());
      KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());

      try {
         kmf.init(keyStore, keyPassword);
      } catch (UnrecoverableKeyException e) {
         throw new GeneralSecurityException("私钥密码不正确，无法解锁私钥。请检查配置文件中的 key.password（或 keystore.password）是否正确。", e);
      }

      KeyManager[] keyManagers = kmf.getKeyManagers();
      if (cfg.getAlias() != null) {
         List<KeyManager> wrapped = new ArrayList();

         for(KeyManager km : keyManagers) {
            if (km instanceof X509KeyManager) {
               X509KeyManager x509 = (X509KeyManager)km;
               wrapped.add(new AliasKeyManager(x509, cfg.getAlias()));
            } else {
               wrapped.add(km);
            }
         }

         keyManagers = (KeyManager[])wrapped.toArray(new KeyManager[0]);
      }

      SSLContext sslContext = SSLContext.getInstance("TLS");
      sslContext.init(keyManagers, (TrustManager[])null, new SecureRandom());
      System.out.println("证书加载方式: " + loaded.modeDesc());
      Certificate[] chain = keyStore.getCertificateChain(selectedAlias);
      if (chain != null && chain.length > 0) {
         Certificate var18 = chain[0];
         if (var18 instanceof X509Certificate) {
            X509Certificate leaf = (X509Certificate)var18;
            printCertificateInfo(leaf, chain.length, selectedAlias);
         }
      }

      return sslContext;
   }

   private static void ensureBouncyCastleProvider() {
      if (Security.getProvider("BC") == null) {
         Security.addProvider(new BouncyCastleProvider());
      }

   }

   private static String resolveKeyAlias(KeyStore keyStore, String requestedAlias) throws GeneralSecurityException {
      if (requestedAlias != null) {
         if (keyStore.containsAlias(requestedAlias) && keyStore.isKeyEntry(requestedAlias)) {
            return requestedAlias;
         } else {
            throw new GeneralSecurityException("证书库中不存在包含私钥的别名: " + requestedAlias);
         }
      } else {
         Enumeration<String> aliases = keyStore.aliases();

         while(aliases.hasMoreElements()) {
            String alias = (String)aliases.nextElement();
            if (keyStore.isKeyEntry(alias)) {
               return alias;
            }
         }

         throw new GeneralSecurityException("证书库中没有任何私钥条目（可能仅包含受信任证书）。请确认导入了带私钥的证书库。");
      }
   }

   private LoadedKeys loadFromKeyStore(ProxyConfig cfg) throws GeneralSecurityException, IOException {
      Path path = cfg.getKeystorePath();
      if (!Files.isRegularFile(path, new LinkOption[0])) {
         throw new IOException("证书库文件不存在或不是普通文件: " + path.toAbsolutePath());
      } else {
         String storeType = cfg.effectiveStoreType();

         KeyStore keyStore;
         try {
            keyStore = tryLoadKeyStore(path, storeType, cfg.storePasswordChars());
         } catch (IOException e) {
            if (isPemFile(path)) {
               throw new IOException("文件 " + path + " 是 PEM 文本格式而非二进制证书库。\n请改用 PEM 导入方式：在配置文件中用 cert.path 指定证书文件，用 key.path 指定私钥文件。", e);
            }

            if (isPasswordError(e)) {
               throw new IOException("无法打开证书库 " + path + "：密码错误或证书库已损坏。\n请检查配置文件中的 keystore.password 是否正确（默认为 changeit）。原始错误: " + e.getMessage(), e);
            }

            String fallbackType = storeType.equals("PKCS12") ? "JKS" : "PKCS12";

            try {
               keyStore = tryLoadKeyStore(path, fallbackType, cfg.storePasswordChars());
               storeType = fallbackType;
            } catch (Exception var8) {
               throw new IOException("加载证书库失败 (" + path + "): " + e.getMessage() + "。若这是 JKS/PKCS12 密码问题请检查 keystore.password；若是 PEM 文件请配置 cert.path 和 key.path。", e);
            }
         }

         resolveKeyAlias(keyStore, cfg.getAlias());
         char[] keyPass = cfg.getKeyPassword() != null ? cfg.getKeyPassword().toCharArray() : cfg.storePasswordChars();
         return new LoadedKeys(keyStore, keyPass, "导入现有证书库 (" + storeType + "): " + path.toAbsolutePath());
      }
   }

   private static KeyStore tryLoadKeyStore(Path path, String type, char[] password) throws GeneralSecurityException, IOException {
      KeyStore ks = KeyStore.getInstance(type);
      InputStream in = Files.newInputStream(path);

      try {
         ks.load(in, password);
      } catch (Throwable var8) {
         if (in != null) {
            try {
               in.close();
            } catch (Throwable var7) {
               var8.addSuppressed(var7);
            }
         }

         throw var8;
      }

      if (in != null) {
         in.close();
      }

      return ks;
   }

   private static boolean isPemFile(Path path) throws IOException {
      byte[] head = new byte[16];
      InputStream in = Files.newInputStream(path);

      int n;
      try {
         n = in.read(head);
      } catch (Throwable var7) {
         if (in != null) {
            try {
               in.close();
            } catch (Throwable var6) {
               var7.addSuppressed(var6);
            }
         }

         throw var7;
      }

      if (in != null) {
         in.close();
      }

      String s = (new String(head, 0, Math.max(n, 0), StandardCharsets.ISO_8859_1)).stripLeading();
      return s.startsWith("-----BEGIN");
   }

   private static boolean isPasswordError(Throwable t) {
      for(; t != null; t = t.getCause()) {
         if (t instanceof UnrecoverableKeyException) {
            return true;
         }

         String msg = t.getMessage();
         if (msg != null) {
            String lower = msg.toLowerCase(Locale.ROOT);
            if (lower.contains("password") || lower.contains("密码") || lower.contains("keystore password was incorrect")) {
               return true;
            }
         }
      }

      return false;
   }

   private LoadedKeys loadFromPem(ProxyConfig cfg) throws GeneralSecurityException, IOException {
      List<X509Certificate> certs = new ArrayList();
      CertificateFactory cf = CertificateFactory.getInstance("X.509");
      InputStream in = Files.newInputStream(cfg.getCertPath());

      try {
         for(Certificate c : cf.generateCertificates(in)) {
            certs.add((X509Certificate)c);
         }
      } catch (Throwable var12) {
         if (in != null) {
            try {
               in.close();
            } catch (Throwable var11) {
               var12.addSuppressed(var11);
            }
         }

         throw var12;
      }

      if (in != null) {
         in.close();
      }

      if (certs.isEmpty()) {
         throw new IOException("在证书文件 " + cfg.getCertPath() + " 中未找到有效的 X.509 证书");
      } else {
         char[] pemKeyPassword = cfg.getKeyPassword() != null ? cfg.getKeyPassword().toCharArray() : (cfg.getKeystorePassword() != null && !"changeit".equals(cfg.getKeystorePassword()) ? cfg.getKeystorePassword().toCharArray() : null);
         PrivateKey privateKey = readPemPrivateKey(cfg.getKeyPath(), pemKeyPassword, certs);
         Certificate[] chain = orderChain(privateKey, certs);
         char[] storePass = "changeit".toCharArray();
         char[] keyPass = pemKeyPassword != null ? pemKeyPassword : storePass;
         String alias = cfg.getAlias() != null ? cfg.getAlias() : "server";
         KeyStore inMemory = KeyStore.getInstance("PKCS12");
         inMemory.load((InputStream)null, (char[])null);
         inMemory.setKeyEntry(alias, privateKey, keyPass, chain);
         Path var10004 = cfg.getCertPath().toAbsolutePath();
         return new LoadedKeys(inMemory, keyPass, "导入 PEM 证书与私钥: cert=" + var10004 + ", key=" + cfg.getKeyPath().toAbsolutePath());
      }
   }

   static Certificate[] orderChain(PrivateKey privateKey, List<X509Certificate> certs) throws GeneralSecurityException {
      String signatureAlgorithm = signatureAlgorithm(privateKey.getAlgorithm());
      byte[] challenge = "HTTPSAgentProxy certificate key match".getBytes(StandardCharsets.US_ASCII);
      Signature signer = Signature.getInstance(signatureAlgorithm, "BC");
      signer.initSign(privateKey);
      signer.update(challenge);
      byte[] signature = signer.sign();
      X509Certificate leaf = null;

      for(X509Certificate candidate : certs) {
         Signature verifier = Signature.getInstance(signatureAlgorithm, "BC");

         try {
            verifier.initVerify(candidate.getPublicKey());
            verifier.update(challenge);
            if (!verifier.verify(signature)) {
               continue;
            }
         } catch (GeneralSecurityException var15) {
            continue;
         }

         if (leaf != null) {
            throw new GeneralSecurityException("PEM 中有多张证书与私钥匹配，无法确定叶证书");
         }

         leaf = candidate;
      }

      if (leaf == null) {
         throw new GeneralSecurityException("PEM 证书与私钥不匹配，未找到可验证私钥签名的叶证书");
      } else {
         Set<X509Certificate> remaining = new LinkedHashSet(certs);
         List<Certificate> ordered = new ArrayList();
         X509Certificate current = leaf;
         ordered.add(leaf);
         remaining.remove(leaf);

         while(!current.getIssuerX500Principal().equals(current.getSubjectX500Principal())) {
            X509Certificate issuer = null;

            for(X509Certificate candidate : remaining) {
               if (current.getIssuerX500Principal().equals(candidate.getSubjectX500Principal())) {
                  try {
                     current.verify(candidate.getPublicKey());
                  } catch (GeneralSecurityException var14) {
                     continue;
                  }

                  if (issuer != null) {
                     throw new GeneralSecurityException("证书 " + current.getSubjectX500Principal() + " 存在多个有效签发者，无法唯一确定证书链");
                  }

                  issuer = candidate;
               }
            }

            if (issuer == null) {
               break;
            }

            ordered.add(issuer);
            remaining.remove(issuer);
            current = issuer;
         }

         if (!remaining.isEmpty()) {
            throw new GeneralSecurityException("PEM 证书链不完整或包含无关证书，无法将所有证书连成唯一链");
         } else {
            return (Certificate[])ordered.toArray(new Certificate[0]);
         }
      }
   }

   private static String signatureAlgorithm(String keyAlgorithm) throws GeneralSecurityException {
      String var10000;
      switch (keyAlgorithm.toUpperCase(Locale.ROOT)) {
         case "RSA":
            var10000 = "SHA256withRSA";
            break;
         case "EC":
         case "ECDSA":
            var10000 = "SHA256withECDSA";
            break;
         case "DSA":
            var10000 = "SHA256withDSA";
            break;
         case "EDDSA":
         case "ED25519":
            var10000 = "Ed25519";
            break;
         case "ED448":
            var10000 = "Ed448";
            break;
         default:
            throw new GeneralSecurityException("不支持校验此类型的 PEM 私钥: " + keyAlgorithm);
      }

      return var10000;
   }

   private static PrivateKey readPemPrivateKey(Path keyPath, char[] password, List<X509Certificate> certs) throws IOException, GeneralSecurityException {
      String content = Files.readString(keyPath, StandardCharsets.US_ASCII);
      if (!content.isEmpty() && content.charAt(0) == '﻿') {
         content = content.substring(1);
      }

      if (content.contains("Proc-Type:") && content.contains("ENCRYPTED")) {
         throw new IOException("检测到旧版 OpenSSL 加密私钥（Proc-Type / DEK-Info）。请先转换为标准 PKCS#8 格式：\n  openssl pkcs8 -topk8 -in 旧私钥.key -out 新私钥.key -passout pass:你的密码\n然后再配合配置文件中的 key.path 和 key.password 使用。");
      } else if (content.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
         if (password != null && password.length != 0) {
            return decryptEncryptedPkcs8(content, password);
         } else {
            throw new IOException("PEM 私钥已加密，但未提供密码。请在配置文件中通过 key.password 指定私钥密码。");
         }
      } else {
         PEMParser parser = new PEMParser(new StringReader(content));

         PrivateKey var21;
         label102: {
            label101: {
               PrivateKey var9;
               label100: {
                  PrivateKey ecPrivateKey;
                  label99: {
                     label98: {
                        label97: {
                           label96: {
                              Object obj;
                              try {
                                 while((obj = parser.readObject()) != null) {
                                    if (obj instanceof PrivateKey) {
                                       PrivateKey pk = (PrivateKey)obj;
                                       var21 = pk;
                                       break label102;
                                    }

                                    if (obj instanceof PrivateKeyInfo) {
                                       PrivateKeyInfo pki = (PrivateKeyInfo)obj;
                                       var21 = toJcaPrivateKey(pki);
                                       break label101;
                                    }

                                    if (obj instanceof PEMKeyPair) {
                                       PEMKeyPair pemKeyPair = (PEMKeyPair)obj;
                                       PrivateKeyInfo info = pemKeyPair.getPrivateKeyInfo();
                                       if (X9ObjectIdentifiers.id_ecPublicKey.equals(info.getPrivateKeyAlgorithm().getAlgorithm())) {
                                          ECPrivateKey ecKey = ECPrivateKey.getInstance(info.parsePrivateKey());
                                          var9 = toJcaPrivateKey(new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ecParameters(ecKey, certs)), ecKey));
                                          break label100;
                                       }

                                       ecPrivateKey = toJcaPrivateKey(info);
                                       break label99;
                                    }

                                    if (obj instanceof RSAPrivateKey) {
                                       RSAPrivateKey rsaPrivateKey = (RSAPrivateKey)obj;
                                       var21 = toJcaPrivateKey(new PrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption), rsaPrivateKey));
                                       break label98;
                                    }

                                    if (obj instanceof ECPrivateKey) {
                                       ECPrivateKey standaloneEcKey = (ECPrivateKey)obj;
                                       var21 = toJcaPrivateKey(new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ecParameters(standaloneEcKey, certs)), standaloneEcKey));
                                       break label97;
                                    }

                                    if (obj instanceof KeyPair) {
                                       KeyPair kp = (KeyPair)obj;
                                       var21 = kp.getPrivate();
                                       break label96;
                                    }
                                 }
                              } catch (Throwable var11) {
                                 try {
                                    parser.close();
                                 } catch (Throwable var10) {
                                    var11.addSuppressed(var10);
                                 }

                                 throw var11;
                              }

                              parser.close();
                              throw new IOException("未在 " + keyPath + " 中找到可识别的私钥。支持格式: PRIVATE KEY (PKCS#8)、RSA PRIVATE KEY (PKCS#1)、EC PRIVATE KEY。");
                           }

                           parser.close();
                           return var21;
                        }

                        parser.close();
                        return var21;
                     }

                     parser.close();
                     return var21;
                  }

                  parser.close();
                  return ecPrivateKey;
               }

               parser.close();
               return var9;
            }

            parser.close();
            return var21;
         }

         parser.close();
         return var21;
      }
   }

   private static ASN1Encodable ecParameters(ECPrivateKey privateKey, List<X509Certificate> certs) throws GeneralSecurityException {
      if (privateKey.getParametersObject() != null) {
         return privateKey.getParametersObject();
      } else {
         for(X509Certificate cert : certs) {
            SubjectPublicKeyInfo publicInfo = SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded());
            if (X9ObjectIdentifiers.id_ecPublicKey.equals(publicInfo.getAlgorithm().getAlgorithm()) && publicInfo.getAlgorithm().getParameters() != null) {
               return publicInfo.getAlgorithm().getParameters();
            }
         }

         throw new GeneralSecurityException("EC PRIVATE KEY 未包含曲线参数，且无法从证书公钥恢复");
      }
   }

   private static PrivateKey toJcaPrivateKey(PrivateKeyInfo pki) throws GeneralSecurityException {
      try {
         return (new JcaPEMKeyConverter()).setProvider("BC").getPrivateKey(pki);
      } catch (PEMException e) {
         throw new GeneralSecurityException("无法解析 PEM 私钥: " + e.getMessage(), e);
      }
   }

   private static PrivateKey decryptEncryptedPkcs8(String pem, char[] password) throws IOException, GeneralSecurityException {
      PemReader pemReader = new PemReader(new StringReader(pem));

      PrivateKey var23;
      label92: {
         PemObject pemObject;
         try {
            while((pemObject = pemReader.readPemObject()) != null) {
               if ("ENCRYPTED PRIVATE KEY".equals(pemObject.getType())) {
                  ASN1InputStream asn1In = new ASN1InputStream(new ByteArrayInputStream(pemObject.getContent()));

                  EncryptedPrivateKeyInfo encryptedInfo;
                  try {
                     encryptedInfo = EncryptedPrivateKeyInfo.getInstance(asn1In.readObject());
                  } catch (Throwable var16) {
                     try {
                        asn1In.close();
                     } catch (Throwable var14) {
                        var16.addSuppressed(var14);
                     }

                     throw var16;
                  }

                  asn1In.close();

                  try {
                     InputDecryptor decryptor = (new JceOpenSSLPKCS8DecryptorProviderBuilder()).setProvider("BC").build(password).get(encryptedInfo.getEncryptionAlgorithm());
                     InputStream decrypted = decryptor.getInputStream(new ByteArrayInputStream(encryptedInfo.getEncryptedData()));

                     byte[] decryptedDer;
                     try {
                        decryptedDer = decrypted.readAllBytes();
                     } catch (Throwable var17) {
                        if (decrypted != null) {
                           try {
                              decrypted.close();
                           } catch (Throwable var13) {
                              var17.addSuppressed(var13);
                           }
                        }

                        throw var17;
                     }

                     if (decrypted != null) {
                        decrypted.close();
                     }

                     PrivateKeyInfo pki;
                     ASN1InputStream decryptedAsn1In = new ASN1InputStream(new ByteArrayInputStream(decryptedDer));

                     try {
                        pki = PrivateKeyInfo.getInstance(decryptedAsn1In.readObject());
                     } catch (Throwable var15) {
                        try {
                           decryptedAsn1In.close();
                        } catch (Throwable var12) {
                           var15.addSuppressed(var12);
                        }

                        throw var15;
                     }

                     decryptedAsn1In.close();
                     var23 = toJcaPrivateKey(pki);
                     break label92;
                  } catch (IOException | GeneralSecurityException e) {
                     throw new GeneralSecurityException("解密 PEM 私钥失败，密码可能不正确或加密算法不受支持: " + ((Exception)e).getMessage(), e);
                  } catch (Exception e) {
                     throw new GeneralSecurityException("解密 PEM 私钥失败（请检查配置文件中的 key.password 是否正确）: " + e.getMessage(), e);
                  }
               }
            }
         } catch (Throwable var20) {
            try {
               pemReader.close();
            } catch (Throwable var11) {
               var20.addSuppressed(var11);
            }

            throw var20;
         }

         pemReader.close();
         throw new IOException("未找到 ENCRYPTED PRIVATE KEY 私钥块");
      }

      pemReader.close();
      return var23;
   }

   private LoadedKeys generateSelfSigned(ProxyConfig cfg) throws GeneralSecurityException, IOException {
      String storeType = cfg.effectiveStoreType();
      PrintStream var10000 = System.out;
      int var10001 = cfg.getKeySize();
      var10000.println("正在生成 " + var10001 + " 位 RSA 自签名证书（有效期 " + cfg.getCertDays() + " 天）...");
      KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
      keyPairGenerator.initialize(cfg.getKeySize(), new SecureRandom());
      KeyPair keyPair = keyPairGenerator.generateKeyPair();
      Set<String> sanEntries = collectSanEntries(cfg);
      GeneralName[] generalNames = buildGeneralNames(sanEntries);
      X500Name subject = (new X500NameBuilder(BCStyle.INSTANCE)).addRDN(BCStyle.CN, cfg.getCn().trim()).build();
      BigInteger serial = (new BigInteger(159, new SecureRandom())).add(BigInteger.ONE);
      Date notBefore = new Date(System.currentTimeMillis() - 300000L);
      Date notAfter = new Date(notBefore.getTime() + (long)cfg.getCertDays() * 86400000L);
      JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(subject, serial, notBefore, notAfter, subject, keyPair.getPublic());
      builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
      builder.addExtension(Extension.keyUsage, true, new KeyUsage(160));
      builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(new KeyPurposeId[]{KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth}));
      builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(generalNames));
      JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();
      builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(keyPair.getPublic()));
      builder.addExtension(Extension.authorityKeyIdentifier, false, extUtils.createAuthorityKeyIdentifier(keyPair.getPublic()));

      ContentSigner signer;
      try {
         signer = (new JcaContentSignerBuilder("SHA256withRSA")).setProvider("BC").build(keyPair.getPrivate());
      } catch (OperatorCreationException e) {
         throw new GeneralSecurityException("创建证书签名器失败: " + e.getMessage(), e);
      }

      X509CertificateHolder holder = builder.build(signer);
      X509Certificate cert = (new JcaX509CertificateConverter()).setProvider("BC").getCertificate(holder);
      cert.verify(keyPair.getPublic());
      cert.checkValidity(new Date());
      char[] storePass = cfg.storePasswordChars();
      char[] keyPass = storeType.equals("PKCS12") ? storePass : (cfg.getKeyPassword() != null ? cfg.getKeyPassword().toCharArray() : storePass);
      String alias = cfg.getAlias() != null ? cfg.getAlias() : "server";
      KeyStore ks = KeyStore.getInstance(storeType);
      ks.load((InputStream)null, (char[])null);
      ks.setKeyEntry(alias, keyPair.getPrivate(), keyPass, new Certificate[]{cert});
      Path keystorePath = cfg.getKeystorePath().toAbsolutePath();
      Path parent = keystorePath.getParent();
      if (parent != null) {
         Files.createDirectories(parent);
      }

      OutputStream out = Files.newOutputStream(keystorePath);

      try {
         ks.store(out, storePass);
      } catch (Throwable var27) {
         if (out != null) {
            try {
               out.close();
            } catch (Throwable var25) {
               var27.addSuppressed(var25);
            }
         }

         throw var27;
      }

      if (out != null) {
         out.close();
      }

      Path certPem = cfg.exportedCertPemPath();
      Path keyPem = cfg.exportedKeyPemPath();
      if (cfg.isExportPem()) {
         exportPem(cert, keyPair.getPrivate(), certPem, keyPem);
      }

      StringBuilder desc = new StringBuilder();
      desc.append("新生成自签名证书，已保存到 ").append(keystorePath);
      if (cfg.isExportPem()) {
         desc.append("\n  已导出 PEM 证书（可导入系统/浏览器信任）: ").append(certPem);
         desc.append("\n  已导出 PEM 私钥（请妥善保管）        : ").append(keyPem);
      }

      return new LoadedKeys(ks, keyPass, desc.toString());
   }

   private static void exportPem(X509Certificate cert, PrivateKey privateKey, Path certPath, Path keyPath) throws IOException {
      Path certParent = certPath.toAbsolutePath().getParent();
      if (certParent != null) {
         Files.createDirectories(certParent);
      }

      JcaPEMWriter writer = new JcaPEMWriter(Files.newBufferedWriter(certPath, StandardCharsets.US_ASCII));

      try {
         writer.writeObject(cert);
      } catch (Throwable var12) {
         try {
            writer.close();
         } catch (Throwable var9) {
            var12.addSuppressed(var9);
         }

         throw var12;
      }

      writer.close();
      writer = new JcaPEMWriter(Files.newBufferedWriter(keyPath, StandardCharsets.US_ASCII));

      try {
         writer.writeObject(new JcaPKCS8Generator(privateKey, (OutputEncryptor)null));
      } catch (Throwable var11) {
         try {
            writer.close();
         } catch (Throwable var8) {
            var11.addSuppressed(var8);
         }

         throw var11;
      }

      writer.close();

      try {
         Files.setPosixFilePermissions(keyPath, PosixFilePermissions.fromString("rw-------"));
      } catch (IOException | UnsupportedOperationException var10) {
      }

   }

   private static Set<String> collectSanEntries(ProxyConfig cfg) {
      Set<String> sans = new LinkedHashSet();
      addNonEmpty(sans, cfg.getCn());
      sans.add("localhost");
      sans.add("127.0.0.1");
      sans.add("::1");

      String extraSan = cfg.getSan();
      if (extraSan != null && !extraSan.isBlank()) {
         for(String item : extraSan.split(",")) {
            addNonEmpty(sans, item);
         }
      }

      return sans.size() > 128 ? (Set)sans.stream().limit(128L).collect(Collectors.toCollection(LinkedHashSet::new)) : sans;
   }

   private static void addNonEmpty(Set<String> set, String value) {
      if (value != null && !value.isBlank()) {
         set.add(value.trim());
      }

   }

   private static GeneralName[] buildGeneralNames(Set<String> sans) throws IOException {
      List<GeneralName> names = new ArrayList();

      for(String san : sans) {
         try {
            if (san.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
               InetAddress addr = InetAddress.getByName(san);
               if (!(addr instanceof Inet4Address)) {
                  throw new IOException("不是有效的 IPv4 地址");
               }

               names.add(new GeneralName(7, san));
            } else if (san.contains(":")) {
               int scopeIndex = san.indexOf(37);
               String cleanIp = scopeIndex >= 0 ? san.substring(0, scopeIndex) : san;
               names.add(new GeneralName(7, cleanIp));
            } else {
               names.add(new GeneralName(2, san));
            }
         } catch (Exception e) {
            throw new IOException("无效的 SAN（主题备用名）条目 '" + san + "': " + e.getMessage(), e);
         }
      }

      return (GeneralName[])names.toArray(new GeneralName[0]);
   }

   private static void printCertificateInfo(X509Certificate cert, int chainLength, String alias) throws GeneralSecurityException {
      System.out.println("证书别名: " + alias + (chainLength > 1 ? "（证书链共 " + chainLength + " 张）" : ""));
      System.out.println("  Subject: " + cert.getSubjectX500Principal().getName());
      System.out.println("  Issuer : " + cert.getIssuerX500Principal().getName());
      PrintStream var10000 = System.out;
      String var10001 = formatDate(cert.getNotBefore());
      var10000.println("  有效期 : " + var10001 + " 至 " + formatDate(cert.getNotAfter()));
      List<String> sanText = new ArrayList();
      Collection<List<?>> sanValues = cert.getSubjectAlternativeNames();
      if (sanValues != null) {
         for(List<?> item : sanValues) {
            if (item != null && item.size() >= 2) {
               Object typeObj = item.get(0);
               Object val = item.get(1);
               int var15;
               if (typeObj instanceof Integer) {
                  Integer n = (Integer)typeObj;
                  var15 = n;
               } else {
                  var15 = -1;
               }

               int type = var15;
               if (type == 2) {
                  sanText.add("DNS:" + val);
               } else if (type == 7) {
                  if (val instanceof byte[]) {
                     byte[] ipBytes = (byte[])val;

                     try {
                        sanText.add("IP:" + InetAddress.getByAddress(ipBytes).getHostAddress());
                     } catch (Exception var12) {
                        sanText.add("IP:" + hexString(ipBytes));
                     }
                  } else {
                     sanText.add("IP:" + val);
                  }
               }
            }
         }
      }

      if (!sanText.isEmpty()) {
         System.out.println("  SAN    : " + String.join(", ", sanText));
      }

      byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
      System.out.println("  公钥   : " + cert.getPublicKey().getAlgorithm());
      System.out.println("  SHA-256: " + colonHex(digest));
   }

   private static String formatDate(Date date) {
      return DATE_FMT.format(LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault()));
   }

   private static String colonHex(byte[] bytes) {
      StringBuilder sb = new StringBuilder(bytes.length * 3);

      for(byte b : bytes) {
         if (sb.length() > 0) {
            sb.append(':');
         }

         sb.append(String.format(Locale.ROOT, "%02X", b));
      }

      return sb.toString();
   }

   private static String hexString(byte[] bytes) {
      StringBuilder sb = new StringBuilder(bytes.length * 2);

      for(byte b : bytes) {
         sb.append(String.format(Locale.ROOT, "%02x", b));
      }

      return sb.toString();
   }

   private static record LoadedKeys(KeyStore keyStore, char[] keyPassword, String modeDesc) {
   }

   private static final class AliasKeyManager extends X509ExtendedKeyManager {
      private final X509KeyManager delegate;
      private final String pinnedAlias;

      AliasKeyManager(X509KeyManager delegate, String pinnedAlias) {
         this.delegate = delegate;
         this.pinnedAlias = pinnedAlias;
      }

      public String[] getClientAliases(String keyType, Principal[] issuers) {
         return this.delegate.getClientAliases(keyType, issuers);
      }

      public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
         return this.delegate.chooseClientAlias(keyType, issuers, socket);
      }

      public String[] getServerAliases(String keyType, Principal[] issuers) {
         return this.delegate.getServerAliases(keyType, issuers);
      }

      public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
         return this.pinnedAlias;
      }

      public X509Certificate[] getCertificateChain(String alias) {
         return this.delegate.getCertificateChain(alias);
      }

      public PrivateKey getPrivateKey(String alias) {
         return this.delegate.getPrivateKey(alias);
      }

      public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
         X509KeyManager var5 = this.delegate;
         if (var5 instanceof X509ExtendedKeyManager extended) {
            return extended.chooseEngineClientAlias(keyType, issuers, engine);
         } else {
            return this.chooseClientAlias(keyType, issuers, (Socket)null);
         }
      }

      public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
         return this.pinnedAlias;
      }
   }
}
