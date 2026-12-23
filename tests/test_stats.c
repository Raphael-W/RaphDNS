// The counters are static, so this includes the source to be able to reset them between tests.
// dnscore's copy of stats.o is never linked in, as nothing here needs a symbol from it
#include "../src/stats.c"
#include "harness.h"

#include <stdlib.h>
#include <string.h>

// FIXTURES
static void reset_stats(void) {
    start_time = 0;
    query_count = resolve_count = cache_count = prefetch_count = block_count = local_count = 0;
    total_cache_response_time = total_resolve_response_time = 0;
}

static bool near(const double a, const double b) {
    const double diff = a - b;
    return diff < 1e-9 && diff > -1e-9;
}

// Returns whether an uptime of `seconds` is formatted as expected
// Retries if the clock ticks part way through, as the uptime would then be a second longer
static bool uptime_formats_as(const time_t seconds, const char *expected) {
    char buf[64];
    int n;
    time_t now;
    do {
        now = now_seconds();
        start_time = now - seconds;
        n = format_uptime(buf, sizeof buf);
    } while (now_seconds() != now);
    return strcmp(buf, expected) == 0 && n == (int)strlen(expected);
}

// COUNTERS
// Each is incremented a different number of times, so a mixed up counter would be caught
static void test_counters_are_independent(void) {
    reset_stats();
    for (int i = 0; i < 1; i++) inc_query_count();
    for (int i = 0; i < 2; i++) inc_resolve_count();
    for (int i = 0; i < 3; i++) inc_cache_count();
    for (int i = 0; i < 4; i++) inc_prefetch_count();
    for (int i = 0; i < 5; i++) inc_block_count();
    for (int i = 0; i < 6; i++) inc_local_count();
    CHECK(get_query_count() == 1);
    CHECK(get_resolve_count() == 2);
    CHECK(get_cache_count() == 3);
    CHECK(get_prefetch_count() == 4);
    CHECK(get_block_count() == 5);
    CHECK(get_local_count() == 6);
}

// RESPONSE TIMES
static void test_averages_without_responses(void) {
    reset_stats();
    CHECK(get_avg_cache_response_time() == 0);
    CHECK(get_avg_resolve_response_time() == 0);
}

static void test_averages(void) {
    reset_stats();
    inc_cache_count();
    add_cache_response_time(100);
    inc_cache_count();
    add_cache_response_time(300);
    inc_resolve_count();
    add_resolve_response_time(5000000000); // Over 32 bits
    inc_resolve_count();
    add_resolve_response_time(7000000000);
    CHECK(get_avg_cache_response_time() == 200);
    CHECK(get_avg_resolve_response_time() == 6000000000);
}

// PERCENTAGES
static void test_percentages_without_queries(void) {
    reset_stats();
    CHECK(get_resolve_percent() == 0);
    CHECK(get_cache_percent() == 0);
    CHECK(get_block_percent() == 0);
    CHECK(get_local_percent() == 0);
    CHECK(get_prefetch_percent() == 0);
    CHECK(get_cache_hit_percent() == 0);
}

static void test_percentages(void) {
    reset_stats();
    query_count = 20;
    resolve_count = 2;
    cache_count = 8;
    prefetch_count = 6;
    block_count = 5;
    local_count = 1;
    CHECK(near(get_resolve_percent(), 10));
    CHECK(near(get_cache_percent(), 40));
    CHECK(near(get_block_percent(), 25));
    CHECK(near(get_local_percent(), 5));
    CHECK(near(get_prefetch_percent(), 75));  // Of cached, not of all queries
    CHECK(near(get_cache_hit_percent(), 80)); // Blocked and local queries never reach the cache
}

// UPTIME
static void test_uptime_starts_at_zero(void) {
    reset_stats();
    set_start_time();
    const time_t uptime = get_uptime();
    CHECK(uptime >= 0 && uptime <= 1);
}

static void test_format_uptime(void) {
    CHECK(uptime_formats_as(0, "0s"));
    CHECK(uptime_formats_as(59, "59s"));
    CHECK(uptime_formats_as(60, "1m 0s"));
    CHECK(uptime_formats_as(3599, "59m 59s"));
    CHECK(uptime_formats_as(3600, "1h 0m 0s"));
    CHECK(uptime_formats_as(86399, "23h 59m 59s"));
    CHECK(uptime_formats_as(86400, "1d 0h 0m 0s"));
    CHECK(uptime_formats_as(3 * 86400 + 4 * 3600 + 12 * 60 + 5, "3d 4h 12m 5s"));
}

// Like snprintf, a short buffer is truncated but the full width is still returned
static void test_format_uptime_truncates(void) {
    char buf[5];
    start_time = now_seconds() - 86400;
    CHECK(format_uptime(buf, sizeof buf) == 11); // "1d 0h 0m 0s"
    CHECK(strcmp(buf, "1d 0") == 0);
}

// MEMORY
static void test_memory(void) {
#if defined(__APPLE__) || defined(__linux__)
    const size_t before = get_memory();
    CHECK(before > 0);

    const size_t size = 32 * 1024 * 1024;
    char *block = malloc(size);
    REQUIRE(block);
    for (size_t i = 0; i < size; i++) ((volatile char *)block)[i] = (char)(i * 31); // Only touched pages count
    CHECK(get_memory() >= before + size / 2);
    free(block);
#endif
}

int main(void) {
    RUN(test_counters_are_independent);

    RUN(test_averages_without_responses);
    RUN(test_averages);

    RUN(test_percentages_without_queries);
    RUN(test_percentages);

    RUN(test_uptime_starts_at_zero);
    RUN(test_format_uptime);
    RUN(test_format_uptime_truncates);

    RUN(test_memory);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
