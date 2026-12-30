/*
 * Copyright (C) 2025 Dremio Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.dremio.iceberg.authmgr.oauth2.http;

import com.dremio.iceberg.authmgr.oauth2.config.HttpConfig;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.http.ReadOnlyHTTPRequest;
import com.nimbusds.oauth2.sdk.http.ReadOnlyHTTPResponse;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import org.apache.hc.client5.http.auth.AuthScope;
import org.apache.hc.client5.http.auth.UsernamePasswordCredentials;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.auth.BasicCredentialsProvider;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.HostnameVerificationPolicy;
import org.apache.hc.client5.http.ssl.HttpsSupport;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.client5.http.ssl.TrustAllStrategy;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.ParseException;
import org.apache.hc.core5.http.io.SocketConfig;
import org.apache.hc.core5.http.io.entity.ByteArrayEntity;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;
import org.apache.hc.core5.http.message.BasicHeader;
import org.apache.hc.core5.http.message.StatusLine;
import org.apache.hc.core5.pool.PoolConcurrencyPolicy;
import org.apache.hc.core5.pool.PoolReusePolicy;
import org.apache.hc.core5.reactor.ssl.SSLBufferMode;
import org.apache.hc.core5.ssl.PrivateKeyStrategy;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class ApacheHttpClient implements HttpClient {

  private static final Logger LOGGER = LoggerFactory.getLogger(ApacheHttpClient.class);

  private final CloseableHttpClient client;

  public ApacheHttpClient() {
    this(HttpClients.createDefault());
  }

  public ApacheHttpClient(HttpConfig config) {
    this(createApacheClientBuilder(config).build());
  }

  public ApacheHttpClient(CloseableHttpClient client) {
    this.client = client;
  }

  @Override
  public ReadOnlyHTTPResponse send(ReadOnlyHTTPRequest httpRequest) throws IOException {
    ClassicHttpRequest apacheRequest = toApacheRequest(httpRequest);
    return client.execute(apacheRequest, ApacheHttpClient::toNimbusResponse);
  }

  @Override
  public void close() {
    try {
      client.close();
    } catch (IOException e) {
      throw new RuntimeException(e);
    }
  }

  private static ClassicHttpRequest toApacheRequest(ReadOnlyHTTPRequest nimbusRequest) {
    URI uri = nimbusRequest.getURI();
    HTTPRequest.Method method = nimbusRequest.getMethod();

    ClassicHttpRequest apacheRequest =
        ClassicRequestBuilder.create(method.name()).setUri(uri).build();

    for (Map.Entry<String, List<String>> entry : nimbusRequest.getHeaderMap().entrySet()) {
      for (String headerValue : entry.getValue()) {
        apacheRequest.addHeader(entry.getKey(), headerValue);
      }
    }

    if (nimbusRequest.getBody() != null) {
      HttpEntity entity =
          new ByteArrayEntity(nimbusRequest.getBody().getBytes(StandardCharsets.UTF_8), null);
      apacheRequest.setEntity(entity);
    }

    return apacheRequest;
  }

  private static ReadOnlyHTTPResponse toNimbusResponse(ClassicHttpResponse apacheResponse)
      throws IOException {

    StatusLine statusLine = new StatusLine(apacheResponse);
    HTTPResponse nimbusResponse = new HTTPResponse(statusLine.getStatusCode());
    nimbusResponse.setStatusMessage(statusLine.getReasonPhrase());

    for (Header header : apacheResponse.getHeaders()) {
      nimbusResponse
          .getHeaderMap()
          .compute(
              header.getName(),
              (k, v) -> {
                if (v == null) {
                  v = new ArrayList<>();
                }
                v.add(header.getValue());
                return v;
              });
    }

    HttpEntity httpEntity = apacheResponse.getEntity();
    if (httpEntity != null) {
      String body;
      try {
        body = EntityUtils.toString(httpEntity, Integer.MAX_VALUE);
      } catch (ParseException e) {
        throw new RuntimeException(e);
      }
      if (StringUtils.isNotBlank(body)) {
        nimbusResponse.setBody(body);
      }
    }
    return nimbusResponse;
  }

  public static HttpClientBuilder createApacheClientBuilder(HttpConfig config) {

    HttpClientBuilder builder =
        HttpClients.custom()
            .disableAuthCaching()
            .disableCookieManagement()
            // Apache's default retry strategy transparently re-sends a request once after a 429 or
            // 503 response (any method, as long as the body is repeatable), sleeping for as long as
            // the server's Retry-After header says before doing so, and after some I/O errors
            // (idempotent methods only, so never token requests). Neither is wanted here: the
            // Retry-After sleep blocks the executor thread that runs the flow for an arbitrary,
            // server-chosen time, bounded only by the flow timeout. Errors are reported to the
            // agent as they happen; it decides when to try again, and honors Retry-After from its
            // scheduler instead.
            .disableAutomaticRetries();

    List<BasicHeader> defaultHeaders =
        config.getHeaders().entrySet().stream()
            .map(e -> new BasicHeader(e.getKey(), e.getValue()))
            .collect(Collectors.toList());
    builder.setDefaultHeaders(defaultHeaders);

    PoolingHttpClientConnectionManagerBuilder connManager =
        PoolingHttpClientConnectionManagerBuilder.create()
            .setPoolConcurrencyPolicy(PoolConcurrencyPolicy.STRICT)
            .setConnPoolPolicy(PoolReusePolicy.LIFO);

    connManager.setDefaultSocketConfig(
        SocketConfig.custom()
            .setTcpNoDelay(true)
            .setSoTimeout(Timeout.of(config.getReadTimeout()))
            .build());

    connManager.setDefaultConnectionConfig(
        ConnectionConfig.custom()
            .setTimeToLive(TimeValue.ofMinutes(5))
            .setValidateAfterInactivity(TimeValue.ofSeconds(10))
            .setConnectTimeout(Timeout.of(config.getConnectionTimeout()))
            .build());

    connManager.setMaxConnTotal(100);
    connManager.setMaxConnPerRoute(10);

    SSLContext sslContext;
    try {
      SSLContextBuilder sslContextBuilder = SSLContextBuilder.create();
      if (config.getSslTrustStorePath().isPresent()) {
        sslContextBuilder.loadTrustMaterial(
            config.getSslTrustStorePath().get(),
            config.getSslTrustStorePassword().map(String::toCharArray).orElse(null));
      } else if (config.isSslTrustAll()) {
        sslContextBuilder.loadTrustMaterial(TrustAllStrategy.INSTANCE);
      }
      if (config.getSslKeyStorePath().isPresent()) {
        loadKeyMaterial(
            sslContextBuilder,
            config.getSslKeyStorePath().get(),
            config.getSslKeyStorePassword(),
            config.getSslKeyStoreAlias());
      }
      sslContext = sslContextBuilder.build();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }

    connManager.setTlsSocketStrategy(
        new DefaultClientTlsStrategy(
            sslContext,
            // null means the JVM defaults (see jdk.tls.client.protocols and
            // jdk.tls.client.cipherSuites)
            config
                .getSslProtocols()
                .or(() ->
                    deprecatedSystemPropertyList("https.protocols", "jdk.tls.client.protocols"))
                .map(list -> list.toArray(new String[0]))
                .orElse(null),
            config
                .getSslCipherSuites()
                .or(() ->
                    deprecatedSystemPropertyList(
                        "https.cipherSuites", "jdk.tls.client.cipherSuites"))
                .map(list -> list.toArray(new String[0]))
                .orElse(null),
            SSLBufferMode.STATIC,
            HostnameVerificationPolicy.CLIENT,
            config.isSslHostnameVerificationEnabled()
                ? HttpsSupport.getDefaultHostnameVerifier()
                : NoopHostnameVerifier.INSTANCE));

    builder.setConnectionManager(connManager.build());

    RequestConfig requestConfig =
        RequestConfig.custom()
            .setResponseTimeout(Timeout.of(config.getReadTimeout()))
            .setRedirectsEnabled(true)
            .setCircularRedirectsAllowed(false)
            .setMaxRedirects(5)
            .setContentCompressionEnabled(config.isCompressionEnabled())
            .build();

    builder.setDefaultRequestConfig(requestConfig);

    if (config.getProxyHost().isPresent() && config.getProxyPort().isPresent()) {
      HttpHost proxy = new HttpHost(config.getProxyHost().get(), config.getProxyPort().getAsInt());
      builder.setProxy(proxy);
      if (config.getProxyUsername().isPresent() && config.getProxyPassword().isPresent()) {
        BasicCredentialsProvider credentialProvider = new BasicCredentialsProvider();
        credentialProvider.setCredentials(
            new AuthScope(proxy),
            new UsernamePasswordCredentials(
                config.getProxyUsername().get(), config.getProxyPassword().get().toCharArray()));
        builder.setDefaultCredentialsProvider(credentialProvider);
      }
    }

    if (!config.isCompressionEnabled()) {
      builder.disableContentCompression();
    }

    return builder;
  }

  private static void loadKeyMaterial(
      SSLContextBuilder sslContextBuilder,
      Path keyStorePath,
      Optional<String> keyStorePassword,
      Optional<String> keyStoreAlias)
      throws Exception {
    // PKCS#12 keystores require the store password and the key password to be identical, so a
    // single password covers both. KeyStore.load() accepts a null password ("no protection") while
    // KeyManagerFactory.init() expects a non-null array (empty array means "empty password").
    char[] storePassword = keyStorePassword.map(String::toCharArray).orElse(null);
    char[] keyPassword = keyStorePassword.map(String::toCharArray).orElse(new char[0]);

    KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
    try (InputStream is = Files.newInputStream(keyStorePath)) {
      keyStore.load(is, storePassword);
    }

    PrivateKeyStrategy strategy = null;
    if (keyStoreAlias.isPresent()) {
      String alias = keyStoreAlias.get();
      if (!keyStore.isKeyEntry(alias)) {
        throw new IllegalArgumentException(
            String.format(
                "Key alias '%s' not found in keystore or is not a private-key entry. Available aliases: %s",
                alias, Collections.list(keyStore.aliases())));
      }
      strategy = (aliases, socket) -> alias;
    }

    sslContextBuilder.loadKeyMaterial(keyStore, keyPassword, strategy);
  }

  /**
   * Returns the comma-separated values of the given legacy system property, if set, and logs a
   * deprecation warning naming its replacement. Support for these properties will be removed in a
   * future release.
   */
  private static Optional<List<String>> deprecatedSystemPropertyList(
      String name, String replacement) {
    String value = System.getProperty(name);
    if (StringUtils.isBlank(value)) {
      return Optional.empty();
    }
    LOGGER.warn(
        "System property '{}' is deprecated and will be ignored in a future release, use '{}' instead",
        name,
        replacement);
    return Optional.of(List.of(value.trim().split(" *, *")));
  }
}
