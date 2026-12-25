#include "config.h"
#include "harness.h"

#include <arpa/inet.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// FIXTURES
static char tmp_dir[PATH_MAX];

// Writes contents to tmp_dir/name and returns the full path (valid until the next call)
static const char *write_file(const char *name, const char *contents) {
    static char path[PATH_MAX];
    if (!FORMAT(path, "%s/%s", tmp_dir, name)) {
        CHECK(!"path too long");
        path[0] = '\0';
        return path;
    }
    FILE *f = fopen(path, "w");
    if (f) { fputs(contents, f); fclose(f); }
    return path;
}

// Returns whether path is tmp_dir/name
static bool in_tmp_dir(const char *path, const char *name) {
    char expected[PATH_MAX];
    return FORMAT(expected, "%s/%s", tmp_dir, name) && strcmp(path, expected) == 0;
}

// Returns the address in text as an in_addr, for checking against subnets
static struct in_addr addr(const char *text) {
    struct in_addr a = {0};
    inet_pton(AF_INET, text, &a);
    return a;
}

// DEFAULTS
static void test_defaults(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(!c.verbose);
    CHECK(c.port == 53);
    CHECK(strcmp(c.interface, "127.0.0.1") == 0);
    CHECK(c.local_records == NULL);
    CHECK(!c.query_log);
    CHECK(strcmp(c.database, DEFAULT_DATABASE) == 0);
    CHECK(strcmp(c.counts_file, DEFAULT_COUNTS_FILE) == 0);
    REQUIRE(c.blocklist_count == 1);
    CHECK(strcmp(c.blocklists[0], DEFAULT_BLOCKLIST) == 0);
    config_free(&c);
}

// By default only private ranges and loopback are allowed, so this isn't an open resolver
static void test_default_allows_only_private(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_allows(&c, addr("10.1.2.3")));
    CHECK(config_allows(&c, addr("172.16.0.1")));
    CHECK(config_allows(&c, addr("172.31.255.255")));
    CHECK(config_allows(&c, addr("192.168.1.42")));
    CHECK(config_allows(&c, addr("127.0.0.1")));
    CHECK(!config_allows(&c, addr("172.32.0.1")));
    CHECK(!config_allows(&c, addr("8.8.8.8")));
    CHECK(!config_allows(&c, addr("192.169.0.1")));
    config_free(&c);
}

// SETTING OPTIONS
static void test_set_valid_values(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_set(&c, "verbose", "yes", NULL) == NULL);
    CHECK(config_set(&c, "port", "5353", NULL) == NULL);
    CHECK(config_set(&c, "interface", "0.0.0.0", NULL) == NULL);
    CHECK(config_set(&c, "local-records", "hosts.txt", NULL) == NULL);
    CHECK(c.verbose);
    CHECK(c.port == 5353);
    CHECK(strcmp(c.interface, "0.0.0.0") == 0);
    CHECK(strcmp(c.local_records, "hosts.txt") == 0); // No base_dir, so left relative to the working directory

    CHECK(config_set(&c, "verbose", "no", NULL) == NULL);
    CHECK(!c.verbose);
    config_free(&c);
}

// A rejected value leaves the option as it was
static void test_set_invalid_values(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_set(&c, "port", "0", NULL) != NULL);
    CHECK(config_set(&c, "port", "65536", NULL) != NULL);
    CHECK(config_set(&c, "port", "12abc", NULL) != NULL);
    CHECK(config_set(&c, "port", "", NULL) != NULL);
    CHECK(c.port == 53);
    CHECK(config_set(&c, "interface", "256.0.0.1", NULL) != NULL);
    CHECK(strcmp(c.interface, "127.0.0.1") == 0);
    CHECK(config_set(&c, "verbose", "maybe", NULL) != NULL);
    CHECK(config_set(&c, "counts-file", "", NULL) != NULL);
    CHECK(config_set(&c, "database", "", NULL) != NULL);
    CHECK(config_set(&c, "query-log", "queries.db", NULL) != NULL); // Used to be a path
    CHECK(config_set(&c, "blocklist", "", NULL) != NULL);
    CHECK(config_set(&c, "no-such-option", "yes", NULL) != NULL);
    CHECK(config_set(&c, "allow-all-clients", "yes", NULL) != NULL); // Replaced by allow
    config_free(&c);
}

static void test_set_invalid_subnets(void) {
    config c;
    REQUIRE(config_init(&c));
    const char *invalid[] = {"", "/24", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/+8", "10.0.0.0/ 8",
                             "10.0.0.0/8x", "256.0.0.0/8", "10.0.0/8", "example.com/8"};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        if (config_set(&c, "allow", invalid[i], NULL) == NULL) {
            fprintf(stderr, "  accepted invalid subnet '%s'\n", invalid[i]);
            CHECK(false);
        }
    }
    CHECK(c.allowed_count == 4); // Rejected values don't replace the defaults
    config_free(&c);
}

// LOADING FILES
static void test_load_file(void) {
    const char *path = write_file("all.conf",
                                  "# A comment\n"
                                  "\n"
                                  "verbose: yes\n"
                                  "  port:5353   # trailing comment\n"
                                  "interface: 0.0.0.0\r\n"
                                  "local-records: \"hosts.txt\"\n"
                                  "counts-file: /var/lib/counts.txt\n"
                                  "database: raphdns.db\n"
                                  "query-log: yes\n");
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == 0);
    CHECK(c.verbose);
    CHECK(c.port == 5353);
    CHECK(strcmp(c.interface, "0.0.0.0") == 0);
    CHECK(in_tmp_dir(c.local_records, "hosts.txt")); // Relative paths are relative to the config file
    CHECK(strcmp(c.counts_file, "/var/lib/counts.txt") == 0);
    CHECK(in_tmp_dir(c.database, "raphdns.db"));
    CHECK(c.query_log);
    config_free(&c);
}

// Each blocklist line adds one, replacing the default rather than adding to it
static void test_load_repeated_blocklists(void) {
    const char *path = write_file("lists.conf", "blocklist: ads.txt\nblocklist: /etc/trackers.txt\n");
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == 0);
    REQUIRE(c.blocklist_count == 2);
    CHECK(in_tmp_dir(c.blocklists[0], "ads.txt"));
    CHECK(strcmp(c.blocklists[1], "/etc/trackers.txt") == 0);
    config_free(&c);
}

// Every bad line is reported, and the good lines are still applied
static void test_load_invalid_lines(void) {
    const char *path = write_file("bad.conf", "port: 99999\nno colon here\nverbose: yes\nunknown: 1\n");
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == -1);
    CHECK(c.port == 53);
    CHECK(c.verbose);
    config_free(&c);
}

static void test_load_missing_file_fails(void) {
    char path[PATH_MAX];
    REQUIRE(FORMAT(path, "%s/does-not-exist.conf", tmp_dir));
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == -1);
    config_free(&c);
}

// ALLOW LIST
// Allowed subnets replace the defaults, so only the listed clients get answers
static void test_allow_list(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_set(&c, "allow", "192.168.1.0/24", NULL) == NULL);
    CHECK(config_set(&c, "allow", "203.0.113.7", NULL) == NULL); // A bare address is a /32
    REQUIRE(c.allowed_count == 2);
    CHECK(config_allows(&c, addr("192.168.1.0")));
    CHECK(config_allows(&c, addr("192.168.1.255")));
    CHECK(!config_allows(&c, addr("192.168.2.1")));
    CHECK(config_allows(&c, addr("203.0.113.7")));
    CHECK(!config_allows(&c, addr("203.0.113.8")));
    CHECK(!config_allows(&c, addr("127.0.0.1"))); // Defaults were replaced
    config_free(&c);
}

// Bits after the prefix in the network address are ignored, and /0 matches everyone
static void test_subnet_edges(void) {
    CHECK(config_subnet_contains((config_subnet){addr("192.168.1.99"), 24}, addr("192.168.1.1")));
    CHECK(config_subnet_contains((config_subnet){addr("0.0.0.0"), 0}, addr("8.8.8.8")));
    CHECK(config_subnet_contains((config_subnet){addr("10.0.0.1"), 32}, addr("10.0.0.1")));
    CHECK(!config_subnet_contains((config_subnet){addr("10.0.0.1"), 32}, addr("10.0.0.2")));
    CHECK(config_subnet_contains((config_subnet){addr("172.16.0.0"), 12}, addr("172.31.0.1")));
    CHECK(!config_subnet_contains((config_subnet){addr("172.16.0.0"), 12}, addr("172.32.0.1")));
}

// LAYERS
// Options set after the file override it, and blocklists set after it replace the file's
static void test_later_layer_overrides(void) {
    const char *path = write_file("layer.conf", "port: 5353\nblocklist: file.txt\nallow: 192.168.1.0/24\n");
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == 0);
    config_end_layer(&c);

    CHECK(config_set(&c, "port", "8053", NULL) == NULL);
    CHECK(config_set(&c, "blocklist", "a.txt", NULL) == NULL);
    CHECK(config_set(&c, "blocklist", "b.txt", NULL) == NULL);
    CHECK(config_set(&c, "allow", "10.0.0.0/8", NULL) == NULL);
    CHECK(c.port == 8053);
    CHECK(c.allowed_count == 1);
    CHECK(!config_allows(&c, addr("192.168.1.1"))); // The file's allowed subnet was replaced
    REQUIRE(c.blocklist_count == 2);
    CHECK(strcmp(c.blocklists[0], "a.txt") == 0);
    CHECK(strcmp(c.blocklists[1], "b.txt") == 0);
    config_free(&c);
}

// A layer without blocklists keeps the earlier ones
static void test_layer_without_blocklists_keeps_them(void) {
    const char *path = write_file("keep.conf", "blocklist: file.txt\n");
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_load(&c, path) == 0);
    config_end_layer(&c);
    CHECK(config_set(&c, "port", "8053", NULL) == NULL);
    REQUIRE(c.blocklist_count == 1);
    CHECK(in_tmp_dir(c.blocklists[0], "file.txt"));
    config_free(&c);
}

// FILE CHECKS
static void test_check_readable(void) {
    CHECK(check_readable(write_file("exists.txt", "")) == NULL);
    char missing[PATH_MAX];
    REQUIRE(FORMAT(missing, "%s/missing.txt", tmp_dir));
    CHECK(check_readable(missing) != NULL);
    CHECK(check_readable("") != NULL);
}

// A missing file is writable as long as its directory is, as it's created at the first save
static void test_check_writable(void) {
    char missing[PATH_MAX];
    REQUIRE(FORMAT(missing, "%s/new.txt", tmp_dir));
    CHECK(check_writable(missing) == NULL);
    CHECK(check_writable("/nonexistent_dir/counts.txt") != NULL);
    CHECK(check_writable("") != NULL);
}

static void test_check_files(void) {
    config c;
    REQUIRE(config_init(&c));
    CHECK(config_set(&c, "counts-file", write_file("counts.txt", ""), NULL) == NULL);
    char database[PATH_MAX];
    REQUIRE(FORMAT(database, "%s/raphdns.db", tmp_dir));
    CHECK(config_set(&c, "database", database, NULL) == NULL);
    CHECK(config_set(&c, "blocklist", write_file("block.txt", "ads.com\n"), NULL) == NULL);
    CHECK(config_check_files(&c));

    CHECK(config_set(&c, "local-records", "/nonexistent_dir/hosts.txt", NULL) == NULL);
    CHECK(!config_check_files(&c));
    config_free(&c);
}

int main(void) {
    const char *base = getenv("TMPDIR");
    snprintf(tmp_dir, sizeof tmp_dir, "%s/dns_config_XXXXXX", base && *base ? base : "/tmp");
    if (!mkdtemp(tmp_dir)) { perror("mkdtemp"); return 1; }

    RUN(test_defaults);
    RUN(test_default_allows_only_private);

    RUN(test_set_valid_values);
    RUN(test_set_invalid_values);
    RUN(test_set_invalid_subnets);

    RUN(test_allow_list);
    RUN(test_subnet_edges);

    RUN(test_load_file);
    RUN(test_load_repeated_blocklists);
    RUN(test_load_invalid_lines);
    RUN(test_load_missing_file_fails);

    RUN(test_later_layer_overrides);
    RUN(test_layer_without_blocklists_keeps_them);

    RUN(test_check_readable);
    RUN(test_check_writable);
    RUN(test_check_files);

    const char *files[] = {"all.conf", "lists.conf", "bad.conf", "layer.conf", "keep.conf", "exists.txt", "counts.txt", "block.txt"};
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        char path[PATH_MAX];
        if (FORMAT(path, "%s/%s", tmp_dir, files[i])) unlink(path);
    }
    rmdir(tmp_dir);
    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
