package com.ciberurjc.siem.repositories;

import com.ciberurjc.siem.models.Event;
import com.ciberurjc.siem.models.EventHistoryQuery;

import java.util.Optional;
import java.util.List;

public interface EventRepository {

    enum SaveResult { STORED, REPLAY, CONFLICT }

    // Consulta original sin filtros
    List<Event> findPage(int fetchLimit, long offset);

    // Nueva consulta con filtros opcionales
    default List<Event> findPage(int fetchLimit, EventHistoryQuery query) {

        // Si no existen filtros, utilizamos la consulta original
        if (query.source() == null
                && query.severity() == null
                && query.from() == null
                && query.to() == null) {

            return findPage(fetchLimit, query.offset());
        }

        // Los repositorios que admitan filtros deben implementar
        // este metodo explicitamente
        throw new UnsupportedOperationException(
                "Filtered history queries are not supported");
    }

    void save(Event event);

    SaveResult saveIfAbsent(Event event);

    Optional<Event> findById(String source, String eventId);
}