package com.ciberurjc.siem.models;

import com.ciberurjc.siem.services.InvalidHistoryQueryException;
import org.springframework.util.MultiValueMap;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Set;

public record EventHistoryQuery(
        int limit,
        long offset,
        String source,
        String severity,
        Instant from,
        Instant to) {

    // Parametros permitidos en la consulta
    private static final Set<String> ALLOWED_PARAMETERS =
            Set.of("limit", "offset", "source", "severity", "from", "to");

    // Fuentes permitidas por el esquema de eventos
    private static final Set<String> SOURCES =
            Set.of("ids", "honeypot", "scanner", "pentesting");

    // Severidades permitidas por el esquema de eventos
    private static final Set<String> SEVERITIES =
            Set.of("info", "low", "medium", "high", "critical");

    // Constructor que valida los parametros
    public EventHistoryQuery {

        // Validamos la paginacion
        if (limit < 1 || limit > 500 || offset < 0
                || offset > Long.MAX_VALUE - limit) {
            throw new InvalidHistoryQueryException();
        }

        // Validamos la fuente si se ha indicado
        if (source != null && !SOURCES.contains(source)) {
            throw new InvalidHistoryQueryException();
        }

        // Validamos la severidad si se ha indicado
        if (severity != null && !SEVERITIES.contains(severity)) {
            throw new InvalidHistoryQueryException();
        }

        // Si existen ambas fechas, from debe ser anterior a to
        if (from != null && to != null && !from.isBefore(to)) {
            throw new InvalidHistoryQueryException();
        }
    }

    // Constructor compatible con las consultas anteriores sin filtros
    public EventHistoryQuery(int limit, long offset) {
        this(limit, offset, null, null, null, null);
    }

    // Construimos la consulta a partir de los parametros HTTP
    public static EventHistoryQuery from(
            MultiValueMap<String, String> parameters) {

        // Rechazamos parametros desconocidos
        if (parameters.keySet().stream()
                .anyMatch(name -> !ALLOWED_PARAMETERS.contains(name))) {
            throw new InvalidHistoryQueryException();
        }

        // Leemos los parametros de paginacion
        long limit = readParameter(parameters, "limit", 100);
        long offset = readParameter(parameters, "offset", 0);

        if (limit < 1 || limit > 500) {
            throw new InvalidHistoryQueryException();
        }

        // Leemos los filtros opcionales
        String source = readOptionalParameter(parameters, "source");
        String severity = readOptionalParameter(parameters, "severity");

        // Leemos y convertimos las fechas
        Instant from = readTimestamp(parameters, "from");
        Instant to = readTimestamp(parameters, "to");

        // Creamos la consulta con todos sus parametros
        return new EventHistoryQuery(
                (int) limit, offset, source, severity, from, to);
    }

    // Lee un parametro opcional y rechaza valores vacios o repetidos
    private static String readOptionalParameter(
            MultiValueMap<String, String> parameters, String name) {

        List<String> values = parameters.get(name);

        // Si no se proporciona, no aplicamos el filtro
        if (values == null) return null;

        // Solo se permite un valor por parametro
        if (values.size() != 1) {
            throw new InvalidHistoryQueryException();
        }

        String value = values.getFirst();

        if (value == null || value.isBlank()) {
            throw new InvalidHistoryQueryException();
        }

        return value;
    }

    // Lee una fecha opcional en formato RFC 3339 UTC con Z
    private static Instant readTimestamp(
            MultiValueMap<String, String> parameters, String name) {

        String value = readOptionalParameter(parameters, name);

        if (value == null) return null;

        // Exigimos fecha completa, hora, segundos y UTC con Z
        if (!value.matches(
                "[0-9]{4}-[0-9]{2}-[0-9]{2}T"
                + "(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                + "(\\.[0-9]{1,9})?Z")) {
            throw new InvalidHistoryQueryException();
        }

        try {
            return Instant.parse(value);
        } catch (DateTimeParseException exception) {
            throw new InvalidHistoryQueryException();
        }
    }

    // Validacion original de los parametros numericos
    private static long readParameter(
            MultiValueMap<String, String> parameters,
            String name, long defaultValue) {

        List<String> values = parameters.get(name);

        if (values == null) return defaultValue;

        if (values.size() != 1) {
            throw new InvalidHistoryQueryException();
        }

        String value = values.getFirst();

        if (value == null || !value.matches("[0-9]{1,19}")) {
            throw new InvalidHistoryQueryException();
        }

        try {
            return Long.parseLong(value);
        } catch (NumberFormatException exception) {
            throw new InvalidHistoryQueryException();
        }
    }
}