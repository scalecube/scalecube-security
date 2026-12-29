package io.scalecube.security.jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class JwksKeyProviderTests {

  private static final String ISSUER = "https://issuer";
  private static final String AUDIENCE = "api";

  private final KeyPair keyPair = newKeyPair();
  private final AtomicInteger fetchCount = new AtomicInteger();
  private final AtomicInteger status = new AtomicInteger(200);
  private final AtomicInteger delayMillis = new AtomicInteger();
  private final AtomicReference<String> jwks = new AtomicReference<>();
  private HttpServer server;

  @BeforeEach
  void beforeEach() throws Exception {
    jwks.set(jwks(rsaJwk("kid-1", keyPair)));
    server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
    server.createContext(
        "/jwks",
        httpCall -> {
          fetchCount.incrementAndGet();
          try {
            Thread.sleep(delayMillis.get());
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          final var body = jwks.get().getBytes(StandardCharsets.UTF_8);
          httpCall.sendResponseHeaders(status.get(), body.length);
          try (var os = httpCall.getResponseBody()) {
            os.write(body);
          }
        });
    server.start();
  }

  @AfterEach
  void afterEach() {
    server.stop(0);
  }

  @Test
  void testResolveToken() throws Exception {
    final var jwtToken = newResolver().resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);

    assertNotNull(jwtToken);
    assertEquals(ISSUER, jwtToken.payload().get("iss"));
  }

  @Test
  void testUnknownKidIsUnavailableAndFetchedOncePerInterval() {
    final var resolver = newResolver();

    for (int i = 0; i < 20; i++) {
      final var cause = resolveError(resolver, newToken(UUID.randomUUID().toString()));
      assertInstanceOf(JwtUnavailableException.class, cause);
    }

    assertEquals(1, fetchCount.get());
  }

  @Test
  void testCallersWaitingForSlowFetchDoNotRefetch() {
    delayMillis.set(500); // longer than minRefreshInterval
    final var resolver = newResolver(Duration.ofMillis(200));
    final var token = newToken("unknown");

    final var results = Stream.generate(() -> resolver.resolveToken(token)).limit(4).toList();

    for (var result : results) {
      final var ex = assertThrows(ExecutionException.class, () -> result.get(5, TimeUnit.SECONDS));
      assertInstanceOf(JwtUnavailableException.class, ex.getCause());
    }
    assertEquals(1, fetchCount.get());
  }

  @Test
  void testFetchCompletesWhenCallersOccupyCommonPool() throws Exception {
    delayMillis.set(200); // let the callers fill the pool
    final var resolver = newResolver();
    final var token = newToken("kid-1");
    final var callers = 2 * Runtime.getRuntime().availableProcessors();

    final var results = Stream.generate(() -> resolver.resolveToken(token)).limit(callers).toList();

    for (var result : results) {
      assertNotNull(result.get(3, TimeUnit.SECONDS));
    }
    assertEquals(1, fetchCount.get());
  }

  @Test
  void testKnownKeyDoesNotRefetch() throws Exception {
    final var resolver = newResolver();

    for (int i = 0; i < 5; i++) {
      resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);
    }

    assertEquals(1, fetchCount.get());
  }

  @Test
  void testRotatedKeyIsFetchedAfterInterval() throws Exception {
    final var resolver = newResolver(Duration.ofMillis(200));
    resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);

    final var newKeyPair = newKeyPair();
    jwks.set(jwks(rsaJwk("kid-1", keyPair), rsaJwk("kid-2", newKeyPair)));
    Thread.sleep(1000);

    final var token = newToken("kid-2", newKeyPair, ISSUER, AUDIENCE);
    assertNotNull(resolver.resolveToken(token).get(3, TimeUnit.SECONDS));
    assertEquals(2, fetchCount.get());
  }

  @Test
  void testServerErrorIsUnavailable() {
    status.set(503);

    assertInstanceOf(JwtUnavailableException.class, resolveError(newResolver(), newToken("kid-1")));
  }

  @Test
  void testConnectionRefusedIsUnavailable() {
    server.stop(0);

    assertInstanceOf(JwtUnavailableException.class, resolveError(newResolver(), newToken("kid-1")));
  }

  @Test
  void testStalledResponseBodyIsUnavailable() {
    server.removeContext("/jwks");
    server.createContext("/jwks", httpCall -> httpCall.sendResponseHeaders(200, 100)); // no body

    assertInstanceOf(JwtUnavailableException.class, resolveError(newResolver(), newToken("kid-1")));
  }

  @Test
  void testNonRsaKeyIsIgnored() {
    jwks.set(jwks("{\"kid\":\"kid-1\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"x\",\"y\":\"y\"}"));

    assertInstanceOf(JwtUnavailableException.class, resolveError(newResolver(), newToken("kid-1")));
  }

  @Test
  void testWrongIssuerIsRejected() {
    final var token = newToken("kid-1", keyPair, "https://other", AUDIENCE);

    final var cause = resolveError(newResolver(), token);
    assertEquals(JwtTokenException.class, cause.getClass());
  }

  @Test
  void testWrongAudienceIsRejected() {
    final var token = newToken("kid-1", keyPair, ISSUER, "other");

    final var cause = resolveError(newResolver(), token);
    assertEquals(JwtTokenException.class, cause.getClass());
  }

  @Test
  void testExpiredKeyIsServedWithinRefreshInterval() throws Exception {
    final var resolver = newResolver(100, Duration.ofSeconds(10));
    resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);
    Thread.sleep(300);

    assertNotNull(resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS));
    assertEquals(1, fetchCount.get());
  }

  @Test
  void testExpiredKeySetIsRefreshed() throws Exception {
    final var resolver = newResolver(100, Duration.ofMillis(100));
    resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);
    Thread.sleep(300);

    assertNotNull(resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS));
    assertEquals(2, fetchCount.get());
  }

  @Test
  void testExpiredKeyIsServedWhenRefreshFails() throws Exception {
    final var resolver = newResolver(100, Duration.ofMillis(100));
    resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS);
    status.set(503);
    Thread.sleep(300);

    assertNotNull(resolver.resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS));
    assertEquals(2, fetchCount.get());
  }

  @Test
  void testInvalidKeyIsSkipped() throws Exception {
    jwks.set(
        jwks(
            "{\"kid\":\"kid-0\",\"kty\":\"RSA\",\"n\":\"!!!\",\"e\":\"AQAB\"}",
            rsaJwk("kid-1", keyPair)));

    assertNotNull(newResolver().resolveToken(newToken("kid-1")).get(3, TimeUnit.SECONDS));
  }

  @Test
  void testEmptyAudienceIsRejected() {
    final var builder =
        Auth0JwtTokenResolver.builder()
            .keyProvider(newKeyProvider(60_000, Duration.ZERO))
            .audience();

    assertThrows(IllegalArgumentException.class, builder::build);
  }

  private Auth0JwtTokenResolver newResolver() {
    return newResolver(Duration.ofSeconds(10));
  }

  private Auth0JwtTokenResolver newResolver(Duration minRefreshInterval) {
    return newResolver(60_000, minRefreshInterval);
  }

  private Auth0JwtTokenResolver newResolver(int keyTtl, Duration minRefreshInterval) {
    return Auth0JwtTokenResolver.builder()
        .keyProvider(newKeyProvider(keyTtl, minRefreshInterval))
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .build();
  }

  private JwksKeyProvider newKeyProvider(int keyTtl, Duration minRefreshInterval) {
    return JwksKeyProvider.builder()
        .jwksUri("http://localhost:" + server.getAddress().getPort() + "/jwks")
        .connectTimeout(Duration.ofSeconds(1))
        .requestTimeout(Duration.ofSeconds(1))
        .keyTtl(keyTtl)
        .minRefreshInterval(minRefreshInterval)
        .build();
  }

  private static Throwable resolveError(Auth0JwtTokenResolver resolver, String token) {
    final var ex =
        assertThrows(
            ExecutionException.class, () -> resolver.resolveToken(token).get(3, TimeUnit.SECONDS));
    return ex.getCause();
  }

  private String newToken(String kid) {
    return newToken(kid, keyPair, ISSUER, AUDIENCE);
  }

  private static String newToken(String kid, KeyPair keyPair, String issuer, String audience) {
    return JWT.create()
        .withKeyId(kid)
        .withIssuer(issuer)
        .withAudience(audience)
        .withClaim("role", "test")
        .sign(
            Algorithm.RSA256(
                (RSAPublicKey) keyPair.getPublic(), (RSAPrivateKey) keyPair.getPrivate()));
  }

  private static String jwks(String... keys) {
    return "{\"keys\":[" + String.join(",", keys) + "]}";
  }

  private static String rsaJwk(String kid, KeyPair keyPair) {
    final var publicKey = (RSAPublicKey) keyPair.getPublic();
    final var encoder = Base64.getUrlEncoder().withoutPadding();
    return "{\"kid\":\""
        + kid
        + "\",\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\""
        + encoder.encodeToString(publicKey.getModulus().toByteArray())
        + "\",\"e\":\""
        + encoder.encodeToString(publicKey.getPublicExponent().toByteArray())
        + "\"}";
  }

  private static KeyPair newKeyPair() {
    try {
      final var generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(2048);
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }
}
