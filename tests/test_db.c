#include "db.h"
#include "harness.h"

// FIXTURES
// Two fake modules, which only count how many times they've been closed
static int first_closes;
static int second_closes;

static int init_ok(sqlite3 *conn) { return conn ? SQLITE_OK : SQLITE_ERROR; }
static int init_fails(sqlite3 *conn) { (void)conn; return SQLITE_ERROR; }
static void close_first(void) { first_closes++; }
static void close_second(void) { second_closes++; }

static void reset_closes(void) { first_closes = second_closes = 0; }

// MODULES
static void test_close_closes_every_module(void) {
    reset_closes();
    REQUIRE(open_db(":memory:"));
    CHECK(db_register_module(init_ok, close_first));
    CHECK(db_register_module(init_ok, close_second));
    CHECK(first_closes == 0 && second_closes == 0); // Not until the database is closed

    close_db();
    CHECK(first_closes == 1);
    CHECK(second_closes == 1);
}

static void test_close_without_modules(void) {
    reset_closes();
    REQUIRE(open_db(":memory:"));
    close_db();
    CHECK(first_closes == 0 && second_closes == 0);
}

// A module that fails to start cleans up after itself, so only the ones before it are closed
static void test_failed_init_closes_earlier_modules(void) {
    reset_closes();
    REQUIRE(open_db(":memory:"));
    CHECK(db_register_module(init_ok, close_first));
    CHECK(!db_register_module(init_fails, close_second));
    CHECK(first_closes == 1);
    CHECK(second_closes == 0);
}

// Modules from before the database was closed mustn't be closed again
static void test_reopen_starts_without_modules(void) {
    reset_closes();
    REQUIRE(open_db(":memory:"));
    CHECK(db_register_module(init_ok, close_first));
    close_db();

    REQUIRE(open_db(":memory:"));
    CHECK(db_register_module(init_ok, close_second));
    close_db();
    CHECK(first_closes == 1);
    CHECK(second_closes == 1);
}

int main(void) {
    RUN(test_close_closes_every_module);
    RUN(test_close_without_modules);
    RUN(test_failed_init_closes_earlier_modules);
    RUN(test_reopen_starts_without_modules);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
