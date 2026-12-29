package io.scalecube.security.jwt;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Provides public keys from a remote JWKS endpoint and caches them temporarily. On lookup of a
 * {@code kid} that is not cached (or when cached key set has expired), the whole key set is
 * re-fetched, at most once per {@code minRefreshInterval}. Lookups of an unknown {@code kid} within
 * that interval fail fast with {@link JwtUnavailableException}, without remote calls. Expired keys
 * keep being served while the key set cannot be refreshed (rate limited, in progress, or failed).
 */
public class JwksKeyProvider {

  private static final Logger LOGGER = LoggerFactory.getLogger(JwksKeyProvider.class);

  private static final ObjectMapper OBJECT_MAPPER = newObjectMapper();

  private final URI jwksUri;
  private final Duration connectTimeout;
  private final Duration requestTimeout;
  private final int keyTtl;
  private final long minRefreshInterval;
  private final HttpClient httpClient;

  private final ReentrantLock refreshLock = new ReentrantLock();
  private volatile KeySet keySet = new KeySet(Map.of(), Long.MIN_VALUE);
  private long lastRefreshTime;

  private JwksKeyProvider(Builder builder) {
    this.jwksUri = Objects.requireNonNull(builder.jwksUri, "jwksUri");
    this.connectTimeout = Objects.requireNonNull(builder.connectTimeout, "connectTimeout");
    this.requestTimeout = Objects.requireNonNull(builder.requestTimeout, "requestTimeout");
    this.keyTtl = builder.keyTtl;
    this.minRefreshInterval =
        Objects.requireNonNull(builder.minRefreshInterval, "minRefreshInterval").toMillis();
    this.httpClient =
        builder.httpClient != null
            ? builder.httpClient
            : HttpClient.newBuilder().connectTimeout(connectTimeout).build();
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * Returns the public key for the given {@code kid}. If not cached, the key set is fetched from
   * the JWKS endpoint and cached for future use.
   *
   * @param kid key id of the public key to retrieve
   * @return {@link Key} object associated with given {@code kid}
   * @throws JwtUnavailableException if key cannot be found or JWKS cannot be retrieved
   */
  public Key getKey(String kid) {
    if (kid == null) {
      throw new JwtTokenException("Missing kid");
    }

    final var current = keySet;
    final var key = current.keys().get(kid);
    if (key != null) {
      if (!current.hasExpired(System.currentTimeMillis())) {
        return key;
      }
      // Expired: refresh, unless another thread is already refreshing, then serve expired key
      if (!refreshLock.tryLock()) {
        return key;
      }
    } else {
      refreshLock.lock();
    }

    try {
      return refreshAndGetKey(kid);
    } finally {
      refreshLock.unlock();
    }
  }

  private Key refreshAndGetKey(String kid) {
    final var now = System.currentTimeMillis();
    var current = keySet;
    final var staleKey = current.keys().get(kid);
    if (staleKey != null && !current.hasExpired(now)) {
      return staleKey; // refreshed by another thread meanwhile
    }

    if (now - lastRefreshTime < minRefreshInterval) {
      if (staleKey != null) {
        return staleKey;
      }
      throw new JwtUnavailableException("Cannot find key by kid: " + kid);
    }

    try {
      current = new KeySet(fetchKeys(), now + keyTtl);
      keySet = current;
    } catch (JwtTokenException ex) {
      if (staleKey != null) {
        LOGGER.warn("Failed to refresh jwk keys, using expired key, kid: {}", kid, ex);
        return staleKey;
      }
      throw ex;
    } finally {
      lastRefreshTime = System.currentTimeMillis();
    }

    final var key = current.keys().get(kid);
    if (key == null) {
      throw new JwtUnavailableException("Cannot find key by kid: " + kid);
    }
    return key;
  }

  private Map<String, Key> fetchKeys() {
    // Not sendAsync(): it needs a free common pool thread to complete, and callers waiting for the
    // keys may occupy them all
    final var responseFuture =
        new FutureTask<>(
            () ->
                httpClient.send(
                    HttpRequest.newBuilder(jwksUri).GET().build(), BodyHandlers.ofByteArray()));
    final var thread = new Thread(responseFuture, "jwks-fetch");
    thread.setDaemon(true);
    thread.start();
    try {
      final var response = responseFuture.get(requestTimeout.toMillis(), TimeUnit.MILLISECONDS);
      if (response.statusCode() != 200) {
        throw new JwtUnavailableException(
            "Failed to retrieve jwk keys, status: " + response.statusCode());
      }
      return toKeys(OBJECT_MAPPER.readValue(response.body(), JwkInfoList.class));
    } catch (IOException | ExecutionException | TimeoutException e) {
      throw new JwtUnavailableException("Failed to retrieve jwk keys", e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new JwtTokenException("Interrupted while retrieving jwk keys", e);
    } finally {
      responseFuture.cancel(true); // closes the connection, no-op if completed
    }
  }

  private static Map<String, Key> toKeys(JwkInfoList jwkInfoList) {
    final var keys = new HashMap<String, Key>();
    if (jwkInfoList.keys() != null) {
      for (var jwkInfo : jwkInfoList.keys()) {
        if (jwkInfo.kid() != null
            && "RSA".equals(jwkInfo.kty())
            && (jwkInfo.use() == null || "sig".equals(jwkInfo.use()))) {
          try {
            keys.put(jwkInfo.kid(), toRsaPublicKey(jwkInfo));
          } catch (Exception ex) {
            LOGGER.warn("Skipping invalid jwk, kid: {}", jwkInfo.kid(), ex);
          }
        }
      }
    }
    return Map.copyOf(keys);
  }

  private static PublicKey toRsaPublicKey(JwkInfo jwkInfo) throws Exception {
    final var decoder = Base64.getUrlDecoder();
    final var modulus = new BigInteger(1, decoder.decode(jwkInfo.modulus()));
    final var exponent = new BigInteger(1, decoder.decode(jwkInfo.exponent()));
    final var keySpec = new RSAPublicKeySpec(modulus, exponent);
    return KeyFactory.getInstance("RSA").generatePublic(keySpec);
  }

  private static ObjectMapper newObjectMapper() {
    final var mapper = new ObjectMapper();
    mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    mapper.configure(SerializationFeature.FAIL_ON_EMPTY_BEANS, false);
    mapper.configure(DeserializationFeature.READ_UNKNOWN_ENUM_VALUES_AS_NULL, true);
    mapper.configure(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS, false);
    mapper.setVisibility(PropertyAccessor.ALL, JsonAutoDetect.Visibility.ANY);
    mapper.setSerializationInclusion(JsonInclude.Include.NON_NULL);
    return mapper;
  }

  private record KeySet(Map<String, Key> keys, long expirationDeadline) {

    boolean hasExpired(long now) {
      return now >= expirationDeadline;
    }
  }

  public static class Builder {

    private URI jwksUri;
    private Duration connectTimeout = Duration.ofSeconds(10);
    private Duration requestTimeout = Duration.ofSeconds(10);
    private int keyTtl = 60 * 1000;
    private Duration minRefreshInterval = Duration.ofSeconds(5);
    private HttpClient httpClient;

    private Builder() {}

    /**
     * Setter for JWKS URI. The JWKS URI typically follows a well-known pattern, such as {@code
     * https://server_domain/.well-known/jwks.json}. This endpoint is a read-only URL that responds
     * to GET requests by returning the JWKS in JSON format.
     *
     * @param jwksUri jwksUri
     * @return this
     */
    public Builder jwksUri(String jwksUri) {
      this.jwksUri = URI.create(jwksUri);
      return this;
    }

    /**
     * Setter for {@code connectTimeout}.
     *
     * @param connectTimeout connectTimeout (optional)
     * @return this
     */
    public Builder connectTimeout(Duration connectTimeout) {
      this.connectTimeout = connectTimeout;
      return this;
    }

    /**
     * Setter for {@code requestTimeout}.
     *
     * @param requestTimeout requestTimeout (optional)
     * @return this
     */
    public Builder requestTimeout(Duration requestTimeout) {
      this.requestTimeout = requestTimeout;
      return this;
    }

    /**
     * Setter for {@code keyTtl}. Keys that was obtained from JWKS URI gets cached for some period
     * of time, after that they being removed from the cache. This caching time period is controlled
     * by {@code keyTtl} setting.
     *
     * @param keyTtl keyTtl in millis (optional)
     * @return this
     */
    public Builder keyTtl(int keyTtl) {
      this.keyTtl = keyTtl;
      return this;
    }

    /**
     * Setter for {@code minRefreshInterval}. Minimum time between two fetches of JWKS. Protects
     * JWKS endpoint (and callers) from being flooded by tokens with unknown {@code kid}.
     *
     * @param minRefreshInterval minRefreshInterval (optional)
     * @return this
     */
    public Builder minRefreshInterval(Duration minRefreshInterval) {
      this.minRefreshInterval = minRefreshInterval;
      return this;
    }

    /**
     * Setter for optional {@link HttpClient}.
     *
     * @param httpClient httpClient
     * @return this
     */
    public Builder httpClient(HttpClient httpClient) {
      this.httpClient = httpClient;
      return this;
    }

    public JwksKeyProvider build() {
      return new JwksKeyProvider(this);
    }
  }
}
