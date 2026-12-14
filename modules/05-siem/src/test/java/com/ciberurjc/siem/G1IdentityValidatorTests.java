package com.ciberurjc.siem;

import com.ciberurjc.siem.security.AuthenticatedIdentity;
import com.ciberurjc.siem.security.G1IdentityValidator;
import com.ciberurjc.siem.security.IdentityUnavailableException;
import com.ciberurjc.siem.security.UnauthenticatedException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Fallos de Identidad vistos por el validador real (SEM-136, contrato identity-auth.md).
 * Un servidor HTTP local hace de G1 y responde lo que pide cada caso; no hace falta Spring ni Docker.
 */
class G1IdentityValidatorTests {

    private static final String TOKEN = "sem136.token-de-prueba.no-debe-aparecer";
    private static final long CONNECT_TIMEOUT_MS = 500;
    private static final long READ_TIMEOUT_MS = 500;

    private final ObjectMapper mapper = JsonMapper.builder().build();
    private final AtomicReference<String> receivedPath = new AtomicReference<>();
    private final AtomicReference<String> receivedAuthorization = new AtomicReference<>();

    private HttpServer g1;
    private ExecutorService g1Threads;
    private volatile Responder responder;

    @FunctionalInterface
    interface Responder {
        void respond(HttpExchange exchange) throws Exception;
    }

    @BeforeEach
    void startFakeIdentity() throws IOException {
        g1 = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        g1Threads = Executors.newCachedThreadPool();
        g1.setExecutor(g1Threads);
        g1.createContext("/", exchange -> {
            receivedPath.set(exchange.getRequestURI().getPath());
            receivedAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            try {
                responder.respond(exchange);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                throw new IOException(e);
            } finally {
                exchange.close();
            }
        });
        g1.start();
    }

    @AfterEach
    void stopFakeIdentity() {
        g1.stop(0);
        g1Threads.shutdownNow();
    }

    private String g1Url() {
        return "http://127.0.0.1:" + g1.getAddress().getPort();
    }

    private G1IdentityValidator validator(String identityUrl) {
        return new G1IdentityValidator(identityUrl, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS, mapper);
    }

    private void answer(int status, String body) {
        responder = exchange -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
        };
    }

    /** Comprueba el 503 y que ni el mensaje ni sus causas contienen el token. */
    private IdentityUnavailableException assertUnavailable(G1IdentityValidator validator, boolean retryLater) {
        IdentityUnavailableException e =
                assertThrows(IdentityUnavailableException.class, () -> validator.validate(TOKEN));
        assertEquals(retryLater, e.retryLater(), "Retry-After solo cuando G1 está caído, lento o con 5xx");
        assertTokenNotIn(e);
        return e;
    }

    private static void assertTokenNotIn(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            String message = String.valueOf(t.getMessage());
            assertFalse(message.contains(TOKEN), "el token aparece en el mensaje: " + message);
        }
    }

    @Test
    void validTokenReturnsTheIdentityConfirmedByG1() {
        answer(200, "{\"valid\":true,\"user_id\":7,\"username\":\"svc-honeypot\",\"role\":\"servicio\"}");

        AuthenticatedIdentity identity = validator(g1Url()).validate(TOKEN);

        assertEquals(new AuthenticatedIdentity("svc-honeypot", "servicio", 7L), identity);
        assertEquals("/auth/validate", receivedPath.get());
        assertEquals("Bearer " + TOKEN, receivedAuthorization.get());
    }

    @Test
    void trailingSlashInIdentityUrlStillCallsAuthValidate() {
        answer(200, "{\"valid\":true,\"user_id\":1,\"username\":\"analista1\",\"role\":\"analista\"}");

        validator(g1Url() + "/").validate(TOKEN);

        assertEquals("/auth/validate", receivedPath.get());
    }

    @Test
    void tokenRejectedByG1IsUnauthenticated() {
        answer(401, "{\"valid\":false}");

        UnauthenticatedException e =
                assertThrows(UnauthenticatedException.class, () -> validator(g1Url()).validate(TOKEN));
        assertTokenNotIn(e);
    }

    @ParameterizedTest
    @ValueSource(ints = {500, 502, 503})
    void serverErrorFromG1IsUnavailableAndRetryable(int status) {
        answer(status, "{\"error\":\"internal\"}");

        assertUnavailable(validator(g1Url()), true);
    }

    @Test
    void slowG1TimesOutAsUnavailableAndRetryable() {
        responder = exchange -> {
            Thread.sleep(5_000); // mucho más que el timeout de lectura configurado
            exchange.sendResponseHeaders(200, -1);
        };
        G1IdentityValidator validator = validator(g1Url());

        // Si el validador esperase a G1 en vez de cortar, el test fallaría aquí.
        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> assertUnavailable(validator, true));
    }

    @Test
    void refusedConnectionIsUnavailableAndRetryable() throws IOException {
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closedPort = socket.getLocalPort();
        }

        assertUnavailable(validator("http://127.0.0.1:" + closedPort), true);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"valid\":false,\"username\":\"svc-ids\",\"role\":\"servicio\"}",
            "{\"username\":\"svc-ids\",\"role\":\"servicio\"}",
            "{\"valid\":true,\"role\":\"servicio\"}",
            "{\"valid\":true,\"username\":\"svc-ids\"}",
            "{\"valid\":true,\"username\":\" \",\"role\":\"servicio\"}",
            "null",
            "esto no es JSON",
            ""
    })
    void incompatibleOkResponseIsUnavailableWithoutRetry(String body) {
        answer(200, body);

        assertUnavailable(validator(g1Url()), false);
    }

    @ParameterizedTest
    @ValueSource(ints = {204, 302, 400, 403, 404})
    void unexpectedStatusIsUnavailableWithoutRetry(int status) {
        responder = exchange -> {
            if (status == 302) {
                exchange.getResponseHeaders().set("Location", "http://127.0.0.1:1/otro-sitio");
            }
            exchange.sendResponseHeaders(status, -1);
        };

        assertUnavailable(validator(g1Url()), false);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void missingIdentityUrlDeniesAccessWithoutCallingAnyone(String identityUrl) {
        assertUnavailable(validator(identityUrl), false);
        assertNull(receivedPath.get(), "no debe llamar a nadie");
    }

    @Test
    void nonHttpIdentityUrlFailsAtStartup() {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> validator("ftp://identidad"));
        assertTrue(e.getMessage().contains("IDENTITY_URL"));
    }
}
