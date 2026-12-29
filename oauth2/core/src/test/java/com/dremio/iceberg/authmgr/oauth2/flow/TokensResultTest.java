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
package com.dremio.iceberg.authmgr.oauth2.flow;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.oauth2.sdk.AccessTokenResponse;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.oauth2.sdk.token.Tokens;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TokensResultTest {

  private static final Instant ISSUED_AT = Instant.parse("2026-01-01T00:00:00Z");

  private static String jwt(Instant exp) {
    JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().subject("test");
    if (exp != null) {
      claims.expirationTime(Date.from(exp));
    }
    return new PlainJWT(claims.build()).serialize();
  }

  @Test
  void ofAccessTokenOnly() {
    TokensResult result = TokensResult.of(new BearerAccessToken("opaque", 60, null), ISSUED_AT);
    assertThat(result.getTokens().getAccessToken().getValue()).isEqualTo("opaque");
    assertThat(result.getTokens().getRefreshToken()).isNull();
    assertThat(result.getIssuedAt()).isEqualTo(ISSUED_AT);
    assertThat(result.getCustomParameters()).isEmpty();
    assertThat(result.getAccessTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(60));
    assertThat(result.getRefreshTokenExpirationTime()).isNull();
  }

  @Test
  void ofAccessTokenResponse() {
    AccessTokenResponse response =
        new AccessTokenResponse(
            new Tokens(new BearerAccessToken("at", 120, null), new RefreshToken("rt")),
            Map.of("refresh_expires_in", 600L));
    TokensResult result = TokensResult.of(response, ISSUED_AT);
    assertThat(result.getTokens().getAccessToken().getValue()).isEqualTo("at");
    assertThat(result.getTokens().getRefreshToken().getValue()).isEqualTo("rt");
    assertThat(result.getIssuedAt()).isEqualTo(ISSUED_AT);
    assertThat(result.getCustomParameters()).containsEntry("refresh_expires_in", 600L);
    assertThat(result.getAccessTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(120));
    assertThat(result.getRefreshTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(600));
  }

  @Test
  void accessTokenExpirationFromExpiresIn() {
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at", 300, null), null), ISSUED_AT, Map.of());
    assertThat(result.getAccessTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(300));
  }

  @Test
  void accessTokenExpiresInTakesPrecedenceOverJwt() {
    String token = jwt(ISSUED_AT.plusSeconds(9999));
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken(token, 300, null), null), ISSUED_AT, Map.of());
    assertThat(result.getAccessTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(300));
  }

  @Test
  void accessTokenExpirationFallsBackToJwtWhenNoLifetime() {
    Instant exp = ISSUED_AT.plusSeconds(500);
    TokensResult result =
        TokensResult.of(new Tokens(new BearerAccessToken(jwt(exp)), null), ISSUED_AT, Map.of());
    assertThat(result.getAccessTokenExpirationTime()).isEqualTo(exp);
  }

  @Test
  void accessTokenExpirationUnknownForOpaqueTokenWithoutLifetime() {
    TokensResult result =
        TokensResult.of(new Tokens(new BearerAccessToken("opaque"), null), ISSUED_AT, Map.of());
    assertThat(result.getAccessTokenExpirationTime()).isNull();
  }

  @Test
  void accessTokenExpirationUnknownForJwtWithoutExpClaim() {
    TokensResult result =
        TokensResult.of(new Tokens(new BearerAccessToken(jwt(null)), null), ISSUED_AT, Map.of());
    assertThat(result.getAccessTokenExpirationTime()).isNull();
  }

  @Test
  void refreshTokenExpirationFromCustomParameter() {
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at"), new RefreshToken("rt")),
            ISSUED_AT,
            Map.of("refresh_expires_in", 1800L));
    assertThat(result.getRefreshTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(1800));
  }

  @Test
  void refreshTokenExpirationFromNonLongNumericCustomParameter() {
    for (Number value : new Number[] {1800, 1800.0, (short) 1800}) {
      TokensResult result =
          TokensResult.of(
              new Tokens(new BearerAccessToken("at"), new RefreshToken("rt")),
              ISSUED_AT,
              Map.of("refresh_expires_in", value));
      assertThat(result.getRefreshTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(1800));
    }
  }

  @Test
  void refreshTokenResponseExpirationTakesPrecedenceOverJwt() {
    RefreshToken refresh = new RefreshToken(jwt(ISSUED_AT.plusSeconds(9999)));
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at"), refresh),
            ISSUED_AT,
            Map.of("refresh_expires_in", 1800L));
    assertThat(result.getRefreshTokenExpirationTime()).isEqualTo(ISSUED_AT.plusSeconds(1800));
  }

  @Test
  void refreshTokenExpirationIgnoresNonPositiveCustomParameter() {
    for (long value : new long[] {0L, -1L}) {
      TokensResult result =
          TokensResult.of(
              new Tokens(new BearerAccessToken("at"), new RefreshToken("rt")),
              ISSUED_AT,
              Map.of("refresh_expires_in", value));
      assertThat(result.getRefreshTokenExpirationTime()).isNull();
    }
  }

  @Test
  void refreshTokenExpirationIgnoresMalformedCustomParameter() {
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at"), new RefreshToken("rt")),
            ISSUED_AT,
            Map.of("refresh_expires_in", "not-a-number"));
    assertThat(result.getRefreshTokenExpirationTime()).isNull();
  }

  @Test
  void refreshTokenExpirationFallsBackToJwt() {
    Instant exp = ISSUED_AT.plusSeconds(7200);
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at"), new RefreshToken(jwt(exp))),
            ISSUED_AT,
            Map.of());
    assertThat(result.getRefreshTokenExpirationTime()).isEqualTo(exp);
  }

  @Test
  void refreshTokenExpirationUnknownWithoutRefreshToken() {
    TokensResult result =
        TokensResult.of(new Tokens(new BearerAccessToken("at"), null), ISSUED_AT, Map.of());
    assertThat(result.getRefreshTokenExpirationTime()).isNull();
  }

  @Test
  void refreshTokenExpirationUnknownForOpaqueRefreshToken() {
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("at"), new RefreshToken("opaque")),
            ISSUED_AT,
            Map.of());
    assertThat(result.getRefreshTokenExpirationTime()).isNull();
  }

  @Test
  void toStringRedactsTokens() {
    TokensResult result =
        TokensResult.of(
            new Tokens(new BearerAccessToken("secret-at"), new RefreshToken("secret-rt")),
            ISSUED_AT,
            Map.of("refresh_expires_in", 600L));
    assertThat(result.toString()).doesNotContain("secret-at", "secret-rt");
  }
}
