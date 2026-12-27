#include "query_log.h"
#include "helpers.h"
#include "packet.h"
#include "db.h"
#include "stats.h"

#include <stdio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <sqlite3.h>
#include <time.h>
#include <unistd.h>

#define COMMIT_INTERVAL 5

static sqlite3 *db;
static sqlite3_stmt *insert_stmt;
static time_t commit_due_time = 0;
static query_log_totals startup_totals; // Read once, as scanning the whole log for every stats query would be slow

// Commits any pending queries, then stops using the database, without closing it. Does nothing if it was never opened
void query_log_close(void) {
    commit_queries();

    sqlite3_finalize(insert_stmt);
    insert_stmt = NULL;
    db = NULL;
}

// Reads the totals over every query already in the log into startup_totals
// Returns SQLITE_OK on success, otherwise the SQLite error code
static int load_startup_totals(void) {
    const char *sql =
        "SELECT COUNT(*),"
        "       COALESCE(SUM(outcome = 'Answered' AND detail = 'from prefetch'), 0),"
        "       COALESCE(SUM(outcome = 'Answered'), 0),"
        "       COALESCE(SUM(outcome = 'Resolved'), 0),"
        "       COALESCE(SUM(outcome = 'Blocked'), 0),"
        "       COALESCE(SUM(outcome = 'Local'), 0),"
        "       COALESCE(SUM(CASE WHEN outcome = 'Answered' THEN duration_ns END), 0),"
        "       COALESCE(SUM(CASE WHEN outcome = 'Resolved' THEN duration_ns END), 0),"
        "       COALESCE(MIN(timestamp), 0) "
        "FROM queries;";

    sqlite3_stmt *stmt;
    int status = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (status != SQLITE_OK) {
        log_db_error();
        return status;
    }
    status = sqlite3_step(stmt);
    if (status != SQLITE_ROW) {
        log_db_error();
        sqlite3_finalize(stmt);
        return status;
    }

    startup_totals = (query_log_totals){
        .total = sqlite3_column_int64(stmt, 0),
        .prefetched = sqlite3_column_int64(stmt, 1),
        .cached = sqlite3_column_int64(stmt, 2),
        .resolved = sqlite3_column_int64(stmt, 3),
        .blocked = sqlite3_column_int64(stmt, 4),
        .local = sqlite3_column_int64(stmt, 5),
        .cache_ns = sqlite3_column_int64(stmt, 6),
        .resolve_ns = sqlite3_column_int64(stmt, 7),
        .first_timestamp_ms = sqlite3_column_int64(stmt, 8),
    };

    sqlite3_finalize(stmt);
    return SQLITE_OK;
}

// Creates the queries table and its index if they don't exist yet, then gets ready to save queries to conn
// Has to be called before any queries are logged, otherwise they'd be counted twice in the totals
// Returns SQLITE_OK on success, otherwise the SQLite error code. Never closes conn, as the caller owns it
int query_log_init(sqlite3 *conn) {
    db = conn;
    int exec_status = SQLITE_OK;

    exec_status = db_begin();
    if (exec_status != SQLITE_OK) {
        query_log_close();
        return exec_status;
    }

    const char* sql =
        "CREATE TABLE IF NOT EXISTS queries ("
            "id          INTEGER PRIMARY KEY,"
            "timestamp   INTEGER NOT NULL,"   // Unix time in ms
            "client      TEXT    NOT NULL,"
            "domain      TEXT,"               // NULL if there was no usable question
            "type        INTEGER,"            // NULL if there was no usable question
            "outcome     TEXT    NOT NULL,"   // "Resolved", "Blocked" etc.
            "detail      TEXT,"               // NULL if there's nothing to add
            "duration_ns INTEGER NOT NULL );"
        "CREATE INDEX IF NOT EXISTS queries_timestamp ON queries (timestamp);";

    exec_status = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) {
        log_db_error();
        db_rollback();
        query_log_close();
        return exec_status;
    }

    exec_status = db_commit();
    if (exec_status != SQLITE_OK) {
        db_rollback();
        query_log_close();
        return exec_status;
    }

    const int totals_status = load_startup_totals();
    if (totals_status != SQLITE_OK) {
        query_log_close();
        return totals_status;
    }

    const char* insert_statement_sql =
        "INSERT INTO queries (timestamp, client, domain, type, outcome, detail, duration_ns)"
        "VALUES (?, ?, ?, ?, ?, ?, ?);";
    int prep_status = sqlite3_prepare_v2(db, insert_statement_sql, -1, &insert_stmt, NULL);
    if (prep_status != SQLITE_OK) {
        log_db_error();
        query_log_close();
    }
    return prep_status;
}

// Inserts a query into the log, starting a transaction if one isn't open so inserts are batched
// question and detail can be NULL
static void save_query(const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed) {
    if (!db) return;

    if (sqlite3_get_autocommit(db) != 0) {
        if (db_begin() == SQLITE_OK) commit_due_time = now_seconds() + COMMIT_INTERVAL;
    }

    char client_address[INET_ADDRSTRLEN];
    const char* success = inet_ntop(AF_INET, &addr->sin_addr, client_address, INET_ADDRSTRLEN);
    if (!success) strcpy(client_address, "");

    const int64_t timestamp = wall_clock_ms();
    sqlite3_bind_int64(insert_stmt, 1, timestamp);                              //timestamp
    sqlite3_bind_text(insert_stmt, 2, client_address, -1, SQLITE_STATIC);       //client
    if (question) {
        sqlite3_bind_text(insert_stmt, 3, question->name, -1, SQLITE_STATIC);   //domain
        sqlite3_bind_int(insert_stmt, 4, question->type);                       //type
    }
    else {
        sqlite3_bind_null(insert_stmt, 3);                                      //domain (null)
        sqlite3_bind_null(insert_stmt, 4);                                      //type (null)
    }
    sqlite3_bind_text(insert_stmt, 5, status, -1, SQLITE_STATIC);               //outcome
    sqlite3_bind_text(insert_stmt, 6, detail, -1, SQLITE_STATIC);               //detail
    sqlite3_bind_int64(insert_stmt, 7, elapsed);                                //duration_ns

    if (sqlite3_step(insert_stmt) != SQLITE_DONE) log_db_error();
    else if (startup_totals.first_timestamp_ms == 0) startup_totals.first_timestamp_ms = timestamp; // The log was empty
    sqlite3_reset(insert_stmt);
}

// Commits the open transaction, if there is one, so the saved queries are written to disk
// If that fails and it's still open, it's due to be tried again after COMMIT_INTERVAL. Does nothing if the log isn't open
void commit_queries(void) {
    if (!db) return;
    db_commit();
    if (sqlite3_get_autocommit(db) != 0) commit_due_time = 0;
    else commit_due_time = now_seconds() + COMMIT_INTERVAL;
}

// Returns when the open transaction should be committed, or 0 if there isn't one
time_t query_log_commit_due(void) {
    return commit_due_time;
}

// Returns the name of a DNS type, for logging
static const char *dns_type_name(const uint16_t type) {
    switch (type) {
    case DNS_TYPE_A:
        return "A";
    case DNS_TYPE_NS:
        return "NS";
    case DNS_TYPE_CNAME:
        return "CNAME";
    case DNS_TYPE_SOA:
        return "SOA";
    case DNS_TYPE_PTR:
        return "PTR";
    case DNS_TYPE_MX:
        return "MX";
    case DNS_TYPE_TXT:
        return "TXT";
    case DNS_TYPE_AAAA:
        return "AAAA";
    case DNS_TYPE_SRV:
        return "SRV";
    case DNS_TYPE_OPT:
        return "OPT";
    case DNS_TYPE_SVCB:
        return "SVCB";
    case DNS_TYPE_HTTPS:
        return "HTTPS";
    case DNS_TYPE_ANY:
        return "ANY";
    default: {
        static char buf[12];
        snprintf(buf, sizeof buf, "TYPE%u", type);
        return buf;
    }
    }
}

// Formats a duration in nanoseconds into out, e.g. "28 us" or "142 ms"
// ASCII units only, as printf width counts bytes and a multi-byte char would misalign the column
static void format_duration(const uint64_t ns, char *out, const size_t len) {
    if (ns < 1000) snprintf(out, len, "%llu ns", (unsigned long long)ns);
    else if (ns < 1000000) snprintf(out, len, "%llu us", (unsigned long long)(ns / 1000));
    else if (ns < 1000000000) snprintf(out, len, "%llu ms", (unsigned long long)(ns / 1000000));
    else snprintf(out, len, "%llu s", (unsigned long long)(ns / 1000000000));
}

// Logs the outcome of a query, if verbose, with how long it took in a fixed-width column after the timestamp
// Nothing depends on the terminal width, so lines stay aligned when the window is resized or output is redirected
// question can be NULL if there isn't a usable one, and detail can be NULL if there's nothing to add
static void print_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed) {
    const char *type = question ? dns_type_name(question->type) : "-";
    const char *name = question ? question->name : "";
    // Details beside a question are bracketed, e.g. "example.com (from cache)"
    const bool bracket = question && detail;

    char timestamp[32];
    log_timestamp(timestamp, sizeof timestamp);

    // Right-aligned to the widest duration ("999 ms"), so the columns after it line up
    char dur[16];
    format_duration(elapsed, dur, sizeof dur);
    char client_address[INET_ADDRSTRLEN];
    const char* success = inet_ntop(AF_INET, &addr->sin_addr, client_address, INET_ADDRSTRLEN);
    if (!success) strcpy(client_address, "");

    // The duration is bold white so it stands out
    // The client is dimmed so it doesn't compete with the coloured status and name
    const bool use_colour = isatty(STDOUT_FILENO);
    const char *dur_style = use_colour ? LOG_BOLD LOG_WHITE : "";
    char prefix[128];
    snprintf(prefix, sizeof prefix, "%s%s%6s%s  %s%-15s%s  ", timestamp,
             dur_style, dur, use_colour ? LOG_RESET : "",
             use_colour ? LOG_DIM : "", client_address, use_colour ? LOG_RESET : "");

    log_message(prefix, colour, "%-9s %-7s %s%s%s%s", status, type, name,
                bracket ? " (" : "", detail ? detail : "", bracket ? ")" : "");
}

// Saves a query to the log, updates states and prints it too if verbose
void log_query(const query_outcome outcome, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose) {
    const char *colour = NULL;
    const char *status = NULL;

    inc_query_count();
    switch (outcome) {
    case OUTCOME_RESOLVED:
        status = "Resolved";
        colour = LOG_GREEN;
        inc_resolve_count();
        add_resolve_response_time(elapsed);
        break;
    case OUTCOME_PREFETCHED:
        inc_prefetch_count();
        // Prefetching is also answering, so should fallthrough to OUTCOME_ANSWERED
    case OUTCOME_ANSWERED:
        status = "Answered";
        colour = LOG_GREEN;
        inc_cache_count();
        add_cache_response_time(elapsed);
        break;
    case OUTCOME_BLOCKED:
        status = "Blocked";
        colour = LOG_RED;
        inc_block_count();
        break;
    case OUTCOME_LOCAL:
        status = "Local";
        colour = detail ? LOG_YELLOW : LOG_GREEN; // Only has a detail if there was no answer
        inc_local_count();
        break;
    case OUTCOME_FAILED:
        status = "Failed";
        colour = LOG_YELLOW;
        break;
    case OUTCOME_REJECTED:
        status = "Rejected";
        colour = LOG_YELLOW;
        break;
    case OUTCOME_MALFORMED:
        status = "Malformed";
        colour = LOG_YELLOW;
        break;
    case OUTCOME_CHAOS:
        status = "Chaos";
        colour = detail ? LOG_YELLOW : LOG_GREEN; // Only has a detail if there was no answer
        break;
    case OUTCOME_REFUSED:
        status = "Refused";
        colour = LOG_YELLOW;
        break;
    case OUTCOME_DUPLICATE:
        status = "Duplicate";
        colour = LOG_YELLOW;
        break;
    }

    if (verbose) print_query(colour, status, question, detail, addr, elapsed);

    save_query(status, question, detail, addr, elapsed);
}

// Fills *out with totals over the whole log: the ones read at startup, plus the live stats since then
// Returns 0 on success, or -1 if the log isn't open
int query_log_stats(query_log_totals *out) {
    if (!db) return -1;

    *out = startup_totals;
    out->total += (int64_t)get_query_count();
    out->prefetched += (int64_t)get_prefetch_count();
    out->cached += (int64_t)get_cache_count();
    out->resolved += (int64_t)get_resolve_count();
    out->blocked += (int64_t)get_block_count();
    out->local += (int64_t)get_local_count();
    out->cache_ns += get_total_cache_response_time();
    out->resolve_ns += get_total_resolve_response_time();
    return 0;
}
