<!--
Copyright (C) 2025 Dremio Corporation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->
# Dremio AuthManager for Apache Iceberg - Post-Quantum Readiness

## Overview

A sufficiently large quantum computer would break the public-key algorithms that OAuth2 relies on
today: RSA, ECDSA and (EC)DH. Such a machine does not exist yet, but the threat model already
matters for data in transit, because of _harvest now, decrypt later_ attacks: an adversary can
record encrypted traffic today and decrypt it once quantum computers become capable enough.

This page explains which parts of the Dremio AuthManager for Apache Iceberg are affected, and what
you can do today to protect your deployment.

| Area                                                                                     | Exposed to "harvest now, decrypt later"? | What to do                                         |
|------------------------------------------------------------------------------------------|------------------------------------------|----------------------------------------------------|
| TLS connections to the authorization server                                              | **Yes**                                  | [Enable hybrid key exchange](#tls-key-exchange)    |
| JWT signatures (`private_key_jwt`, DPoP proofs)                                          | No                                       | Nothing yet; see [Signatures](#signatures)         |
| TLS client certificates (`tls_client_auth`, `self_signed_tls_client_auth`)               | No                                       | Nothing yet; see [Signatures](#signatures)         |
| HMAC-based assertions (`client_secret_jwt`)                                              | No                                       | Nothing; see [Symmetric algorithms](#symmetric-algorithms) |

## TLS Key Exchange

Every request the AuthManager sends to the authorization server travels over TLS, and many of them
carry long-lived secrets: client secrets, refresh tokens, authorization codes, resource owner
passwords, and subject or actor tokens for token exchange. The access tokens the AuthManager
obtains are then sent to the Iceberg REST catalog, also over TLS.

If the TLS key exchange uses only classical algorithms (for example, `x25519` or `secp256r1`), a
recording of that traffic could be decrypted in the future, exposing those secrets. Client secrets
are the most sensitive, since they often remain valid for months or years.

TLS 1.3 solves this with _hybrid_ key exchange, which combines a classical algorithm with the
post-quantum ML-KEM algorithm (FIPS 203). The most widely deployed hybrid group is
`X25519MLKEM768`. The connection stays secure as long as either of the two algorithms remains
unbroken.

The AuthManager does not implement TLS itself: both HTTP client types (`default` and `apache`, see
`rest.auth.oauth2.http.client-type`) delegate to the Java Secure Socket Extension (JSSE) of the
JVM. Which key exchange groups are offered therefore depends on the JVM and on the JSSE provider
in use, not on the AuthManager. The same JVM-wide settings generally also apply to the connections
that Iceberg itself opens to the REST catalog.

### Option 1: Run on a Recent JDK (Recommended)

The JDK's built-in TLS implementation offers `X25519MLKEM768` first by default in:

* JDK 25, starting with update 25.0.5 (October 2026);
* JDK 27 and later ([JEP 527](https://openjdk.org/jeps/527)).

No configuration is required: the AuthManager does not override the JVM's default named groups.

JDK 17, JDK 21, and JDK 25 updates prior to 25.0.5 do not support hybrid key exchange in their
built-in TLS implementation.

### Option 2: Use the Bouncy Castle JSSE Provider

If you cannot upgrade your JDK, you can use the Bouncy Castle JSSE provider (BCJSSE), which
supports hybrid key exchange on all JDK versions supported by the AuthManager:

* BCJSSE 1.87 and later offer `X25519MLKEM768` first by default.
* BCJSSE 1.81 to 1.86 support `X25519MLKEM768` but do not prefer it. Set the
  `jdk.tls.namedGroups` system property to put it first, for example:
  `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1`.

BCJSSE requires the `bctls-jdk18on`, `bcutil-jdk18on` and `bcprov-jdk18on` JARs on the classpath,
and must be registered as a security provider ahead of the JDK's own `SunJSSE` provider. See the
[Bouncy Castle documentation](https://www.bouncycastle.org/documentation/) for instructions.

> [!NOTE]
> The AuthManager's runtime JAR does not bundle Bouncy Castle. See your platform's guide (for
> example, [Apache Spark](./spark.md) or [Apache Flink](./flink.md)) for how to add JARs to the
> classpath.

### Requirements and Pitfalls

* **TLS 1.3 is required.** Hybrid key exchange is not available in TLS 1.2. If you set
  `rest.auth.oauth2.http.ssl.protocols`, make sure it includes `TLSv1.3`. Restricting it to
  `TLSv1.2` silently disables post-quantum key exchange.
* **The authorization server must support it too.** If the server does not support any hybrid
  group, the connection falls back to a classical group without error. The same applies to any
  TLS-terminating proxy or load balancer in front of the server, since that is where the key
  exchange actually happens.
* **Do not override the named groups by accident.** If you already set `jdk.tls.namedGroups` for
  other reasons, add `X25519MLKEM768` at the front of the list.

### Verifying the Negotiated Group

With the JDK's built-in TLS implementation, you can check which key exchange group is negotiated by
enabling JSSE debug logging with `-Djavax.net.debug=ssl:handshake` and looking for `X25519MLKEM768`
in the `key_share` extension of the server's response. This output is verbose and may include sensitive information; do not enable it
in production.

## Signatures

The AuthManager creates digital signatures in several places:

* client assertions for the `private_key_jwt` authentication method (RSA, RSA-PSS or ECDSA);
* [DPoP](./dpop.md) proofs (RSA, RSA-PSS or ECDSA);
* TLS client certificates for [mutual TLS](./mtls.md).

Unlike encrypted traffic, signatures are not exposed to "harvest now, decrypt later" attacks: a
quantum computer built in the future cannot retroactively make a past signature useful to an
attacker. Moreover, client assertions are short-lived (5 minutes by default) and DPoP keys are
generated in memory and never persisted.

Migrating these signatures to a post-quantum algorithm such as ML-DSA (FIPS 204, used in JOSE per
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) is therefore less urgent. It also requires
support from the authorization server, which is not yet widely available. The AuthManager does not
support ML-DSA currently; support will be considered once the underlying OAuth2 libraries and
mainstream authorization servers support it.

> [!NOTE]
> ML-DSA signatures and public keys are much larger than their classical equivalents (3,309 and
> 1,952 bytes, respectively, for ML-DSA-65). Since a DPoP proof embeds both the public key and a
> signature and is sent with every request, ML-DSA-based DPoP proofs may exceed the HTTP header
> size limits of some servers and proxies.

## Symmetric Algorithms

Symmetric algorithms such as HMAC and AES are only moderately weakened by quantum computers, and are
considered safe when used with sufficiently long keys. The `client_secret_jwt` authentication
method uses HMAC (`HS256`, `HS384` or `HS512`); the client secret must be at least as long as the
hash output (for example, 512 bits for the default `HS512`), which provides an adequate security
margin.

With `client_secret_basic` and `client_secret_post`, however, the client secret itself is sent to
the authorization server with every token request. Protecting it is a matter of
[TLS key exchange](#tls-key-exchange).
