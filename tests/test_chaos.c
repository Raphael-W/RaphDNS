// add_txt_answer_record and the stats counters are static, so this includes the sources to get access to them.
// dnscore's copies of chaos.o and stats.o are never linked in, as nothing here needs a symbol from them
#include "../src/chaos.c"
#include "../src/stats.c"
#include "db.h"
#include "harness.h"
#include "query_log.h"

#include <arpa/inet.h>
#include <limits.h>

// FIXTURES
static char tmp_dir[PATH_MAX];

// The counters start at 0 when the server does
static void reset_stats(void) {
    query_count = resolve_count = cache_count = prefetch_count = block_count = local_count = 0;
    total_cache_response_time = total_resolve_response_time = 0;
}

static dns_packet chaos_query(const char *name, const uint16_t type) {
    dns_packet p = {.id = 0x1234, .rd = true, .qd_count = 1};
    snprintf(p.question.name, sizeof p.question.name, "%s", name);
    p.question.type = type;
    p.question.class = DNS_CLASS_CH;
    return p;
}

// Returns whether answer i is a TXT record holding exactly text
static bool answer_is(const dns_packet *reply, const int i, const char *text) {
    if (i >= reply->an_count) return false;
    const dns_record *r = &reply->answers[i];
    const size_t len = strlen(text);
    return r->type == DNS_TYPE_TXT && r->rdlength == len + 1 && r->rdata[0] == len && memcmp(r->rdata + 1, text, len) == 0;
}

// Like answer_is, but the text only has to start with prefix, for values that vary between runs
static bool answer_starts(const dns_packet *reply, const int i, const char *prefix) {
    if (i >= reply->an_count) return false;
    const dns_record *r = &reply->answers[i];
    const size_t len = strlen(prefix);
    return r->type == DNS_TYPE_TXT && r->rdlength == r->rdata[0] + 1 && r->rdata[0] >= len && memcmp(r->rdata + 1, prefix, len) == 0;
}

static void remove_db(const char *path) {
    const char *suffixes[] = {"", "-wal", "-shm"};
    for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
        char file[PATH_MAX + 4];
        snprintf(file, sizeof file, "%s%s", path, suffixes[i]);
        unlink(file);
    }
}

// TXT RECORDS
// A TXT string's length is stored in one byte, so 255 is the longest that fits
static void test_txt_length_limit(void) {
    dns_packet query = chaos_query("version.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    char text[257];
    memset(text, 'a', sizeof text);
    text[256] = '\0';
    CHECK(add_txt_answer_record(&query.question, &reply, "%s", text) == -1);
    CHECK(reply.an_count == 0);

    text[255] = '\0';
    CHECK(add_txt_answer_record(&query.question, &reply, "%s", text) == 0);
    CHECK(answer_is(&reply, 0, text));
    free_dns_packet(&reply);
}

// REPLIES
static void test_reply_header(void) {
    dns_packet query = chaos_query("version.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.id == 0x1234);
    CHECK(reply.qr && reply.aa && reply.ra && reply.rd);
    CHECK(reply.rcode == DNS_RCODE_NOERROR);
    CHECK(reply.qd_count == 1);
    CHECK(strcmp(reply.question.name, "version.server") == 0);
    CHECK(reply.question.type == DNS_TYPE_TXT && reply.question.class == DNS_CLASS_CH);
    free_dns_packet(&reply);

    query.rd = false; // RD is copied from the query
    reply = (dns_packet){0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(!reply.rd);
    free_dns_packet(&reply);
}

static void test_version(void) {
    dns_packet query = chaos_query("version.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.an_count == 1);
    CHECK(answer_is(&reply, 0, "raphdns " VERSION));
    if (reply.an_count == 1) {
        CHECK(strcmp(reply.answers[0].name, "version.server") == 0);
        CHECK(reply.answers[0].class == DNS_CLASS_CH);
        CHECK(reply.answers[0].ttl == 0); // Stats change, so clients shouldn't cache any of these
    }
    free_dns_packet(&reply);
}

static void test_id(void) {
    char hostname[MAXHOSTNAMELEN] = {0};
    REQUIRE(gethostname(hostname, sizeof hostname - 1) == 0);

    dns_packet query = chaos_query("id.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.an_count == 1);
    CHECK(answer_is(&reply, 0, hostname));
    free_dns_packet(&reply);
}

// Names match in any case, and the reply keeps the client's spelling
static void test_name_ignores_case(void) {
    dns_packet query = chaos_query("VeRsIoN.SERVER", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(strcmp(reply.question.name, "VeRsIoN.SERVER") == 0);
    CHECK(reply.an_count == 1 && strcmp(reply.answers[0].name, "VeRsIoN.SERVER") == 0);
    free_dns_packet(&reply);
}

static void test_wrong_type_has_no_data(void) {
    const char *names[] = {"version.server", "id.server", "stats.server", "all.stats.server"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        dns_packet query = chaos_query(names[i], DNS_TYPE_A);
        dns_packet reply = {0};
        CHECK(chaos_get_reply(&query, &reply) == CHAOS_NO_DATA);
        CHECK(reply.rcode == DNS_RCODE_NOERROR);
        CHECK(reply.an_count == 0);
        free_dns_packet(&reply);
    }
}

static void test_unknown_name_refused(void) {
    const char *names[] = {"example.com", "server", "x.version.server", ""};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        dns_packet query = chaos_query(names[i], DNS_TYPE_TXT);
        dns_packet reply = {0};
        CHECK(chaos_get_reply(&query, &reply) == CHAOS_REFUSED);
        CHECK(reply.rcode == DNS_RCODE_REFUSED);
        CHECK(reply.an_count == 0);
        free_dns_packet(&reply);
    }
}

// LIVE STATS
static void test_stats(void) {
    reset_stats();
    set_start_time();
    for (int i = 0; i < 20; i++) inc_query_count();
    for (int i = 0; i < 2; i++) inc_resolve_count();
    for (int i = 0; i < 8; i++) inc_cache_count();
    for (int i = 0; i < 6; i++) inc_prefetch_count();
    for (int i = 0; i < 5; i++) inc_block_count();
    inc_local_count();
    add_cache_response_time(8 * 250000);     // 0.25 ms each
    add_resolve_response_time(2 * 12500000); // 12.5 ms each

    dns_packet query = chaos_query("stats.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.an_count == 11);
    CHECK(answer_starts(&reply, 0, "Memory: "));
    CHECK(answer_starts(&reply, 1, "Uptime: "));
    CHECK(answer_is(&reply, 2, "Queries: 20"));
    CHECK(answer_is(&reply, 3, "Cache hit rate: 80.0%"));
    CHECK(answer_is(&reply, 4, "Resolved: 2 (10.0%)"));
    CHECK(answer_is(&reply, 5, "Cached: 8 (40.0%)"));
    CHECK(answer_is(&reply, 6, "Prefetched: 6 (75.0% of cached)"));
    CHECK(answer_is(&reply, 7, "Blocked: 5 (25.0%)"));
    CHECK(answer_is(&reply, 8, "Local: 1 (5.0%)"));
    CHECK(answer_is(&reply, 9, "Avg cached response: 0.25ms"));
    CHECK(answer_is(&reply, 10, "Avg resolved response: 12.50ms"));

    // Every record survives being sent
    uint8_t buf[4096];
    const int len = create_dns_packet(buf, sizeof buf, &reply);
    CHECK(len > 0);
    if (len > 0) {
        dns_packet parsed;
        CHECK(parse_dns_packet(buf, (size_t)len, &parsed) == len);
        CHECK(parsed.an_count == 11);
        CHECK(answer_is(&parsed, 10, "Avg resolved response: 12.50ms"));
        free_dns_packet(&parsed);
    }
    free_dns_packet(&reply);
}

// WHOLE LOG STATS
static void test_all_stats_without_log(void) {
    dns_packet query = chaos_query("all.stats.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.an_count == 1);
    CHECK(answer_is(&reply, 0, "Query log disabled (start with -q)"));
    free_dns_packet(&reply);
}

// An empty log has nothing to divide by
static void test_all_stats_empty_log(void) {
    char path[PATH_MAX];
    REQUIRE(FORMAT(path, "%s/%s", tmp_dir, "empty.db"));
    sqlite3 *conn = open_db(path);
    REQUIRE(conn);
    reset_stats();
    REQUIRE(query_log_init(conn) == SQLITE_OK);

    dns_packet query = chaos_query("all.stats.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(reply.an_count == 10);
    CHECK(answer_is(&reply, 0, "Since: never"));
    CHECK(answer_is(&reply, 1, "Queries: 0"));
    CHECK(answer_is(&reply, 2, "Cache hit rate: 0.0%"));
    CHECK(answer_is(&reply, 3, "Resolved: 0 (0.0%)"));
    CHECK(answer_is(&reply, 5, "Prefetched: 0 (0.0% of cached)"));
    CHECK(answer_is(&reply, 8, "Avg cached response: 0.00ms"));
    free_dns_packet(&reply);
    query_log_close();
    close_db();
    remove_db(path);
}

static void test_all_stats(void) {
    char path[PATH_MAX];
    REQUIRE(FORMAT(path, "%s/%s", tmp_dir, "all.db"));
    sqlite3 *conn = open_db(path);
    REQUIRE(conn);
    reset_stats();
    REQUIRE(query_log_init(conn) == SQLITE_OK);

    struct sockaddr_in addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, "192.168.1.5", &addr.sin_addr);
    const dns_question q = {.name = "example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN};
    log_query(OUTCOME_ANSWERED, &q, "from cache", &addr, 1000000, false);
    log_query(OUTCOME_PREFETCHED, &q, "from prefetch", &addr, 2000000, false);
    log_query(OUTCOME_ANSWERED, &q, "from cache", &addr, 3000000, false);
    log_query(OUTCOME_RESOLVED, &q, NULL, &addr, 40000000, false);
    log_query(OUTCOME_BLOCKED, &q, NULL, &addr, 1, false);
    log_query(OUTCOME_BLOCKED, &q, "CNAME", &addr, 1, false);
    log_query(OUTCOME_LOCAL, &q, NULL, &addr, 1, false);
    log_query(OUTCOME_MALFORMED, NULL, NULL, &addr, 1, false); // Only counted in the total

    dns_packet query = chaos_query("all.stats.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER); // Includes queries that aren't committed yet
    CHECK(reply.an_count == 10);
    CHECK(answer_starts(&reply, 0, "Since: 2"));
    CHECK(answer_is(&reply, 1, "Queries: 8"));
    CHECK(answer_is(&reply, 2, "Cache hit rate: 75.0%"));
    CHECK(answer_is(&reply, 3, "Resolved: 1 (12.5%)"));
    CHECK(answer_is(&reply, 4, "Cached: 3 (37.5%)"));
    CHECK(answer_is(&reply, 5, "Prefetched: 1 (33.3% of cached)"));
    CHECK(answer_is(&reply, 6, "Blocked: 2 (25.0%)"));
    CHECK(answer_is(&reply, 7, "Local: 1 (12.5%)"));
    CHECK(answer_is(&reply, 8, "Avg cached response: 2.00ms"));
    CHECK(answer_is(&reply, 9, "Avg resolved response: 40.00ms"));
    free_dns_packet(&reply);
    query_log_close();
    close_db();
    remove_db(path);
}

// The totals from before a restart are read back once, then the live stats are added on top
static void test_all_stats_after_restart(void) {
    char path[PATH_MAX];
    REQUIRE(FORMAT(path, "%s/%s", tmp_dir, "restart.db"));
    sqlite3 *conn = open_db(path);
    REQUIRE(conn);
    reset_stats();
    REQUIRE(query_log_init(conn) == SQLITE_OK);

    const struct sockaddr_in addr = {.sin_family = AF_INET};
    log_query(OUTCOME_ANSWERED, NULL, "from cache", &addr, 1000000, false);
    log_query(OUTCOME_ANSWERED, NULL, "from cache", &addr, 1000000, false);
    log_query(OUTCOME_PREFETCHED, NULL, "from prefetch", &addr, 1000000, false);
    log_query(OUTCOME_RESOLVED, NULL, NULL, &addr, 10000000, false);
    log_query(OUTCOME_BLOCKED, NULL, NULL, &addr, 1, false);
    query_log_totals before;
    CHECK(query_log_stats(&before) == 0);
    query_log_close();
    close_db();

    conn = open_db(path);
    REQUIRE(conn);
    reset_stats();
    REQUIRE(query_log_init(conn) == SQLITE_OK);
    log_query(OUTCOME_PREFETCHED, NULL, "from prefetch", &addr, 5000000, false);
    log_query(OUTCOME_RESOLVED, NULL, NULL, &addr, 30000000, false);
    log_query(OUTCOME_LOCAL, NULL, NULL, &addr, 1, false);

    query_log_totals after;
    CHECK(query_log_stats(&after) == 0);
    CHECK(after.total == 8);
    CHECK(after.cached == 4);
    CHECK(after.prefetched == 2);
    CHECK(after.resolved == 2);
    CHECK(after.blocked == 1);
    CHECK(after.local == 1);
    CHECK(before.first_timestamp_ms > 0);
    CHECK(after.first_timestamp_ms == before.first_timestamp_ms);

    dns_packet query = chaos_query("all.stats.server", DNS_TYPE_TXT);
    dns_packet reply = {0};
    CHECK(chaos_get_reply(&query, &reply) == CHAOS_ANSWER);
    CHECK(answer_is(&reply, 8, "Avg cached response: 2.00ms")); // Over all 4, not the average of 1ms and 5ms
    CHECK(answer_is(&reply, 9, "Avg resolved response: 20.00ms"));
    free_dns_packet(&reply);
    query_log_close();
    close_db();
    remove_db(path);
}

int main(void) {
    const char *base = getenv("TMPDIR");
    snprintf(tmp_dir, sizeof tmp_dir, "%s/dns_chaos_XXXXXX", base && *base ? base : "/tmp");
    if (!mkdtemp(tmp_dir)) { perror("mkdtemp"); return 1; }

    RUN(test_txt_length_limit);

    RUN(test_reply_header);
    RUN(test_version);
    RUN(test_id);
    RUN(test_name_ignores_case);
    RUN(test_wrong_type_has_no_data);
    RUN(test_unknown_name_refused);

    RUN(test_stats);

    RUN(test_all_stats_without_log);
    RUN(test_all_stats_empty_log);
    RUN(test_all_stats);
    RUN(test_all_stats_after_restart);

    rmdir(tmp_dir);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
