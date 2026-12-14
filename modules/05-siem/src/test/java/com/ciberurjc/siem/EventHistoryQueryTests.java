package com.ciberurjc.siem;

import com.ciberurjc.siem.models.EventHistoryQuery;
import com.ciberurjc.siem.services.InvalidHistoryQueryException;
import org.junit.jupiter.api.Test;
import org.springframework.util.LinkedMultiValueMap;
import static org.junit.jupiter.api.Assertions.*;

class EventHistoryQueryTests {
    @Test
    void defaultsAndExplicitValuesProduceTheSameQuery() {
        var parameters = new LinkedMultiValueMap<String, String>();
        assertEquals(new EventHistoryQuery(100, 0), EventHistoryQuery.from(parameters));
        parameters.add("limit", "100");
        parameters.add("offset", "0");
        assertEquals(new EventHistoryQuery(100, 0), EventHistoryQuery.from(parameters));
    }

    @Test
    void acceptsBoundariesWithoutOverflow() {
        for (int limit : new int[]{1, 500}) {
            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add("limit", Integer.toString(limit));
            parameters.add("offset", Long.toString(Long.MAX_VALUE - limit));
            var query = EventHistoryQuery.from(parameters);
            assertEquals(Long.MAX_VALUE, Math.addExact(query.offset(), query.limit()));
        }
    }

    @Test
    void rejectsMalformedOrExcessiveInputBeforeStorage() {
        for (String value : new String[]{"", " ", "-1", "+1", "1.5", "1e2", "NaN", "0 OR 1=1",
                "0;DROP TABLE events", "9223372036854775808", "00000000000000000000", "\uFF11\uFF12"}) {
            for (String name : new String[]{"limit", "offset"}) {
                var parameters = new LinkedMultiValueMap<String, String>();
                parameters.add(name, value);
                assertThrows(InvalidHistoryQueryException.class, () -> EventHistoryQuery.from(parameters), name + ": " + value);
            }
        }
    }

    @Test
    void rejectsDuplicatesUnknownNamesAndInvalidRanges() {
        var duplicate = new LinkedMultiValueMap<String, String>();
        duplicate.add("limit", "1");
        duplicate.add("limit", "2");
        assertThrows(InvalidHistoryQueryException.class, () -> EventHistoryQuery.from(duplicate));
        var unknown = new LinkedMultiValueMap<String, String>();
        unknown.add("order", "event_id DESC");
        assertThrows(InvalidHistoryQueryException.class, () -> EventHistoryQuery.from(unknown));
        for (int limit : new int[]{0, 501, Integer.MAX_VALUE}) {
            assertThrows(InvalidHistoryQueryException.class, () -> new EventHistoryQuery(limit, 0));
        }
        assertThrows(InvalidHistoryQueryException.class, () -> new EventHistoryQuery(100, -1));
        assertThrows(InvalidHistoryQueryException.class, () -> new EventHistoryQuery(100, Long.MAX_VALUE - 99));
    }

    @Test
    void acceptsAllFiltersTogether() {
        var parameters = new LinkedMultiValueMap<String, String>();

        parameters.add("source", "ids");
        parameters.add("severity", "high");
        parameters.add("from", "2026-12-01T10:00:00Z");
        parameters.add("to", "2026-12-01T12:00:00Z");

        var query = EventHistoryQuery.from(parameters);

        assertEquals("ids", query.source());
        assertEquals("high", query.severity());
        assertEquals(java.time.Instant.parse("2026-12-01T10:00:00Z"), query.from());
        assertEquals(java.time.Instant.parse("2026-12-01T12:00:00Z"), query.to());
        assertEquals(100, query.limit());
        assertEquals(0, query.offset());
    }

    @Test
    void acceptsAllSourcesAndSeverities() {
        for (String source : new String[]{
                "ids", "honeypot", "scanner", "pentesting"}) {

            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add("source", source);

            assertEquals(source, EventHistoryQuery.from(parameters).source());
        }

        for (String severity : new String[]{
                "info", "low", "medium", "high", "critical"}) {

            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add("severity", severity);

            assertEquals(severity, EventHistoryQuery.from(parameters).severity());
        }
    }

    @Test
    void acceptsIndependentTemporalBounds() {
        var fromParameters = new LinkedMultiValueMap<String, String>();
        fromParameters.add("from", "2026-12-01T10:00:00Z");

        var fromQuery = EventHistoryQuery.from(fromParameters);

        assertNotNull(fromQuery.from());
        assertNull(fromQuery.to());

        var toParameters = new LinkedMultiValueMap<String, String>();
        toParameters.add("to", "2026-12-01T12:00:00Z");

        var toQuery = EventHistoryQuery.from(toParameters);

        assertNull(toQuery.from());
        assertNotNull(toQuery.to());
    }

    @Test
    void rejectsInvalidAndRepeatedFilters() {
        String[][] invalidFilters = {
                {"source", "unknown"},
                {"source", "IDS"},
                {"source", ""},
                {"source", "ids' OR '1'='1"},
                {"severity", "urgent"},
                {"severity", ""},
                {"from", "2026-12-01"},
                {"from", "2026-12-01T10:00:00+01:00"},
                {"from", "2026-02-30T10:00:00Z"},
                {"to", "invalid"}
        };

        for (String[] filter : invalidFilters) {
            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add(filter[0], filter[1]);

            assertThrows(InvalidHistoryQueryException.class,
                    () -> EventHistoryQuery.from(parameters));
        }

        String[][] validFilters = {
                {"source", "ids"},
                {"severity", "high"},
                {"from", "2026-12-01T10:00:00Z"},
                {"to", "2026-12-01T12:00:00Z"}
        };

        for (String[] filter : validFilters) {
            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add(filter[0], filter[1]);
            parameters.add(filter[0], filter[1]);

            assertThrows(InvalidHistoryQueryException.class,
                    () -> EventHistoryQuery.from(parameters));
        }
    }

    @Test
    void rejectsEqualOrReversedTemporalBounds() {
        for (String to : new String[]{
                "2026-12-01T10:00:00Z",
                "2026-12-01T09:00:00Z"}) {

            var parameters = new LinkedMultiValueMap<String, String>();
            parameters.add("from", "2026-12-01T10:00:00Z");
            parameters.add("to", to);

            assertThrows(InvalidHistoryQueryException.class,
                    () -> EventHistoryQuery.from(parameters));
        }
    }
}
