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
package com.dremio.iceberg.authmgr.oauth2.config;

import com.dremio.iceberg.authmgr.oauth2.OAuth2Config;
import com.dremio.iceberg.authmgr.oauth2.config.validator.ConfigValidator;
import com.dremio.iceberg.authmgr.oauth2.http.HttpClient;
import com.dremio.iceberg.authmgr.oauth2.http.HttpClientType;
import com.google.errorprone.annotations.MustBeClosed;
import io.smallrye.config.WithDefault;
import io.smallrye.config.WithName;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

/** Configuration properties for HTTP clients. */
public interface HttpConfig {

  String GROUP_NAME = "http";
  String PREFIX = OAuth2Config.PREFIX + '.' + GROUP_NAME;

  String CLIENT_TYPE = "client-type";
  String READ_TIMEOUT = "read-timeout";
  String CONNECT_TIMEOUT = "connect-timeout";
  String HEADERS = "headers";
  String COMPRESSION_ENABLED = "compression.enabled";
  String SSL_PROTOCOLS = "ssl.protocols";
  String SSL_CIPHER_SUITES = "ssl.cipher-suites";
  String SSL_HOSTNAME_VERIFICATION_ENABLED = "ssl.hostname-verification.enabled";
  String SSL_TRUST_ALL = "ssl.trust-all";
  String SSL_TRUSTSTORE_PATH = "ssl.trust-store.path";
  String SSL_TRUSTSTORE_PASSWORD = "ssl.trust-store.password";
  String SSL_KEYSTORE_PATH = "ssl.key-store.path";
  String SSL_KEYSTORE_PASSWORD = "ssl.key-store.password";
  String SSL_KEYSTORE_ALIAS = "ssl.key-store.alias";
  String PROXY_HOST = "proxy.host";
  String PROXY_PORT = "proxy.port";
  String PROXY_USERNAME = "proxy.username";
  String PROXY_PASSWORD = "proxy.password";

  String DEFAULT_READ_TIMEOUT = "PT30S";
  String DEFAULT_CONNECT_TIMEOUT = "PT10S";

  /** Creates an HTTP client based on this configuration. */
  @MustBeClosed
  default HttpClient newHttpClient() {
    return getClientType().newHttpClient(this);
  }

  /**
   * The type of HTTP client to use for making HTTP requests to the OAuth2 server. Valid values are:
   *
   * <ul>
   *   <li>{@link HttpClientType#DEFAULT}: uses the built-in URLConnection-based client provided by
   *       the underlying OAuth2 library.
   *   <li>{@link HttpClientType#APACHE}: uses the Apache HttpClient library, provided by Iceberg's
   *       runtime.
   * </ul>
   *
   * <p>Optional, defaults to {@code default}.
   */
  @WithName(CLIENT_TYPE)
  @WithDefault("DEFAULT")
  HttpClientType getClientType();

  /**
   * The read timeout for HTTP requests. Optional, defaults to {@value #DEFAULT_READ_TIMEOUT}. Must
   * be a valid <a href="https://en.wikipedia.org/wiki/ISO_8601#Durations">ISO-8601 duration</a>.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(READ_TIMEOUT)
  @WithDefault(DEFAULT_READ_TIMEOUT)
  Duration getReadTimeout();

  /**
   * The connection timeout for HTTP requests. Optional, defaults to {@value
   * #DEFAULT_CONNECT_TIMEOUT}. Must be a valid <a
   * href="https://en.wikipedia.org/wiki/ISO_8601#Durations">ISO-8601 duration</a>.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(CONNECT_TIMEOUT)
  @WithDefault(DEFAULT_CONNECT_TIMEOUT)
  Duration getConnectionTimeout();

  /**
   * HTTP headers to include in each HTTP request. This is a prefix property, and multiple values
   * can be set, each with a different key and value.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(HEADERS)
  Map<String, String> getHeaders();

  /**
   * Whether to enable compression for HTTP requests. Optional, defaults to {@code true}.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(COMPRESSION_ENABLED)
  @WithDefault("true")
  boolean isCompressionEnabled();

  /**
   * A comma-separated list of SSL protocols to use for HTTPS requests. Optional, defaults to the
   * JVM's default client protocols, which can be set with the {@code jdk.tls.client.protocols}
   * system property.
   *
   * <p>If this option is not set, the {@code https.protocols} system property is also honored. This
   * is deprecated and will be removed in a future release: use {@code jdk.tls.client.protocols}
   * instead.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_PROTOCOLS)
  Optional<List<String>> getSslProtocols();

  /**
   * A comma-separated list of SSL cipher suites to use for HTTPS requests. Optional, defaults to
   * the JVM's default client cipher suites, which can be set with the {@code
   * jdk.tls.client.cipherSuites} system property.
   *
   * <p>If this option is not set, the {@code https.cipherSuites} system property is also honored.
   * This is deprecated and will be removed in a future release: use {@code
   * jdk.tls.client.cipherSuites} instead.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_CIPHER_SUITES)
  Optional<List<String>> getSslCipherSuites();

  /**
   * Whether to enable SSL hostname verification for HTTPS requests.
   *
   * <p>WARNING: Disabling hostname verification is a security risk and should only be used for
   * testing purposes.
   *
   * <p>Optional, defaults to {@code true}.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_HOSTNAME_VERIFICATION_ENABLED)
  @WithDefault("true")
  boolean isSslHostnameVerificationEnabled();

  /**
   * Whether to trust all SSL certificates for HTTPS requests.
   *
   * <p>WARNING: Trusting all SSL certificates is a security risk and should only be used for
   * testing purposes.
   *
   * <p>Optional, defaults to {@code false}.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_TRUST_ALL)
  @WithDefault("false")
  boolean isSslTrustAll();

  /**
   * Path to the trust store to use for HTTPS requests. Optional, defaults to the system trust
   * store.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_TRUSTSTORE_PATH)
  Optional<Path> getSslTrustStorePath();

  /**
   * Password for the trust store to use for HTTPS requests. Optional, defaults to no password.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}, or if {@link #SSL_TRUSTSTORE_PATH} is not set.
   */
  @WithName(SSL_TRUSTSTORE_PASSWORD)
  Optional<String> getSslTrustStorePassword();

  /**
   * Path to a key store containing the client certificate and private key to present to the OAuth2
   * server during the TLS handshake. Used to enable mutual TLS (mTLS) client authentication on the
   * token endpoint, as defined by <a href="https://www.rfc-editor.org/rfc/rfc8705">RFC 8705</a>.
   *
   * <p>The key store format is the platform default (typically PKCS#12). Optional; if not set, no
   * client certificate is presented.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(SSL_KEYSTORE_PATH)
  Optional<Path> getSslKeyStorePath();

  /**
   * Password protecting the key store referenced by {@link #SSL_KEYSTORE_PATH}. The same password
   * is used to unlock the private key entry (PKCS#12 key stores require both passwords to be
   * identical). Optional; defaults to no password.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}, or if {@link #SSL_KEYSTORE_PATH} is not set.
   */
  @WithName(SSL_KEYSTORE_PASSWORD)
  Optional<String> getSslKeyStorePassword();

  /**
   * The alias of the key entry to use from the key store. Optional; if not set, the first matching
   * key in the store is used.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}, or if {@link #SSL_KEYSTORE_PATH} is not set.
   */
  @WithName(SSL_KEYSTORE_ALIAS)
  Optional<String> getSslKeyStoreAlias();

  /**
   * Proxy host to use for HTTP requests. Optional, defaults to no proxy. If set, the proxy port
   * must also be set.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(PROXY_HOST)
  Optional<String> getProxyHost();

  /**
   * Proxy port to use for HTTP requests. Optional, defaults to no proxy. If set, the proxy host
   * must also be set.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(PROXY_PORT)
  OptionalInt getProxyPort();

  /**
   * Proxy username to use for HTTP requests. Optional, defaults to no authentication. If set, the
   * proxy password must also be set.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(PROXY_USERNAME)
  Optional<String> getProxyUsername();

  /**
   * Proxy password to use for HTTP requests. Optional, defaults to no authentication. If set, the
   * proxy username must also be set.
   *
   * <p>This setting is ignored when the {@linkplain #CLIENT_TYPE client type} is set to {@code
   * default}.
   */
  @WithName(PROXY_PASSWORD)
  Optional<String> getProxyPassword();

  default void validate() {
    ConfigValidator validator = new ConfigValidator();
    if (getSslTrustStorePath().isPresent()) {
      validator.check(
          Files.isReadable(getSslTrustStorePath().get()),
          PREFIX + '.' + SSL_TRUSTSTORE_PATH,
          "http: SSL truststore path '%s' is not a file or is not readable",
          getSslTrustStorePath().get());
    }
    if (getSslKeyStorePath().isPresent()) {
      validator.check(
          Files.isReadable(getSslKeyStorePath().get()),
          PREFIX + '.' + SSL_KEYSTORE_PATH,
          "http: SSL keystore path '%s' is not a file or is not readable",
          getSslKeyStorePath().get());
    }
    if (getSslKeyStoreAlias().isPresent()) {
      validator.check(
          getSslKeyStorePath().isPresent(),
          PREFIX + '.' + SSL_KEYSTORE_ALIAS,
          "http: SSL keystore alias requires a keystore path to be configured");
    }
    validator.validate();
  }
}
