package com.gateway.syncro.security;

import java.nio.charset.StandardCharsets;

import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import reactor.core.publisher.Mono;

@Component
// El nombre de la clase AuthFilterGatewayFilterFactory para que el yml lo encuentre como "AuthFilter"
public class AuthFilterGatewayFilterFactory
        extends AbstractGatewayFilterFactory<AbstractGatewayFilterFactory.NameConfig> {

    private final JwtUtil jwtUtil;

    public AuthFilterGatewayFilterFactory(JwtUtil jwtUtil) {
        super(NameConfig.class);
        this.jwtUtil = jwtUtil;
    }

    @Override
    public GatewayFilter apply(NameConfig config) {
        return (exchange, chain) -> {

            String path = exchange.getRequest().getPath().value();

            // Rutas públicas: pasan sin token
            if (path.startsWith("/auth/login") || path.startsWith("/auth/register")) {
                return chain.filter(exchange);
            }

            // Busca el header Authorization: Bearer <token>
            String authHeader = exchange.getRequest()
                    .getHeaders()
                    .getFirst(HttpHeaders.AUTHORIZATION);

            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                return onError(exchange, "Token ausente");
            }

            String token = authHeader.substring(7);

            try {
                Claims claims = jwtUtil.validateToken(token);

                // Inyecta datos del usuario como headers internos
                // Los microservicios los pueden leer sin necesitar JWT
                ServerHttpRequest mutatedRequest = exchange.getRequest()
                        .mutate()
                        .header("X-User-Email", claims.getSubject())
                        .header("X-User-Rol", claims.get("rol", String.class))
                        .build();

                return chain.filter(exchange.mutate().request(mutatedRequest).build());

            } catch (ExpiredJwtException e) {
                return onError(exchange, "Token expirado");
            } catch (JwtException e) {
                return onError(exchange, "Token invalido");
            }
        };
    }

    // Responde 401 con JSON antes de llegar al microservicio
    private Mono<Void> onError(
            org.springframework.web.server.ServerWebExchange exchange,
            String mensaje) {

        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

        String body = """
                {"error": "%s", "status": 401}
                """.formatted(mensaje);

        DataBuffer buffer = response.bufferFactory()
                .wrap(body.getBytes(StandardCharsets.UTF_8));

        return response.writeWith(Mono.just(buffer));
    }
}