package com.ciberurjc.siem.controller;

import com.ciberurjc.siem.models.EventHistoryQuery;
import com.ciberurjc.siem.models.EventHistoryResponse;
import com.ciberurjc.siem.services.EventHistoryService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

@RestController
@RequestMapping("/events")
public class EventHistoryController {

    private final EventHistoryService history;

    public EventHistoryController(EventHistoryService history) {
        this.history = history;
    }

    @GetMapping(produces = "application/json")
    public ResponseEntity<EventHistoryResponse> listEvents(
            @RequestParam MultiValueMap<String, String> parameters,
            HttpServletRequest request) {

        // Validamos los parametros recibidos
        EventHistoryQuery query = EventHistoryQuery.from(parameters);

        // Consultamos el historico aplicando los filtros
        EventHistoryResponse page = history.findPage(query);

        // Construimos el enlace a la siguiente pagina
        String next = page.next_offset() == null ? null
                : buildNext(query, page.next_offset(), request);

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new EventHistoryResponse(
                        page.events(), page.next_offset(), next));
    }

    private String buildNext(EventHistoryQuery query, long nextOffset,
            HttpServletRequest request) {

        // Conservamos la ruta relativa y la paginacion
        var builder = UriComponentsBuilder
                .fromPath(request.getContextPath() + "/events")
                .queryParam("limit", query.limit())
                .queryParam("offset", nextOffset);

        // Conservamos los filtros aplicados
        if (query.source() != null) {
            builder.queryParam("source", query.source());
        }

        if (query.severity() != null) {
            builder.queryParam("severity", query.severity());
        }

        if (query.from() != null) {
            builder.queryParam("from", query.from().toString());
        }

        if (query.to() != null) {
            builder.queryParam("to", query.to().toString());
        }

        return builder.build().encode().toUriString();
    }
}