#include <errno.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "blocklist.h"
#include "config.h"
#include "local.h"
#include "network.h"
#include "query_log.h"
#include "popular.h"
#include "db.h"

#define USAGE "usage: %s [-v] [-q] [-a subnet]... [-p port] [-b address] [-l local_records_file] [-c query_counts_file] [-s database] [-d blocklist_file]... [-f config_file]\n"

// A config option given on the command line, kept until the config file has been read so it can override it
typedef struct {
    char flag;
    const char *key;
    const char *value;
} cli_option;

// Returns the config key a flag sets, or NULL if it doesn't set one
static const char *flag_key(const int flag) {
    switch (flag) {
    case 'v': return "verbose";
    case 'a': return "allow";
    case 'p': return "port";
    case 'b': return "interface";
    case 'l': return "local-records";
    case 'c': return "counts-file";
    case 'q': return "query-log";
    case 's': return "database";
    case 'd': return "blocklist";
    default: return NULL;
    }
}

// Builds the config from the defaults, then the config file, then the command line, each overriding the last
// The config file is only read if given with -f. Returns false (printing why) if anything is invalid
static bool build_config(config *cfg, const int argc, char *argv[]) {
    // Options are collected first, so they can be applied after the config file
    cli_option *options = malloc(argc * sizeof *options);
    if (!options) return false;
    size_t option_count = 0;
    const char *config_path = NULL;

    int opt;
    // "vqa:p:b:l:c:s:d:f:h" -> -v, -q and -h are flags, the rest take an argument
    while ((opt = getopt(argc, argv, "vqa:p:b:l:c:s:d:f:h")) != -1) {
        const char *key = flag_key(opt);
        if (key) { // -v and -q have no argument, so they switch their option on
            options[option_count++] = (cli_option){.flag = (char)opt, .key = key, .value = opt == 'v' || opt == 'q' ? "yes" : optarg};
        } else if (opt == 'f') {
            config_path = optarg;
        } else if (opt == 'h') {
            printf(USAGE, argv[0]);
            free(options);
            exit(0);
        } else { // Unknown option or missing argument (getopt already printed an error)
            free(options);
            return false;
        }
    }

    // getopt stops at the first one, so any options after it would be silently ignored
    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        free(options);
        return false;
    }

    bool ok = true;
    if (config_path) {
        const char *error = check_readable(config_path);
        if (error) {
            fprintf(stderr, "Invalid config file %s: %s\n", config_path, error);
            ok = false;
        } else if (config_load(cfg, config_path) != 0) {
            ok = false;
        }
    }
    config_end_layer(cfg);

    for (size_t i = 0; i < option_count; i++) {
        const char *error = config_set(cfg, options[i].key, options[i].value, NULL);
        if (error) {
            fprintf(stderr, "Invalid -%c %s: %s\n", options[i].flag, options[i].value, error);
            ok = false;
        }
    }

    free(options);
    return ok && config_check_files(cfg);
}

// Seeds rand(), creates the data directory, builds the config, loads local records and blocklists, opens the database,
// then runs the server. Returns its exit status
int main(int argc, char *argv[]) {
    srand(time(NULL)); // Randomise rand() calls
    if (mkdir(DEFAULT_DATA_DIR, 0755) == -1) {
        if (errno != EEXIST) {
            fprintf(stderr, "Failed to create data directory: %s\n", strerror(errno));
            return 1;
        }
    }

    config cfg;
    if (!config_init(&cfg)) {
        fprintf(stderr, "Failed to allocate config\n");
        config_free(&cfg);
        return 1;
    }
    if (!build_config(&cfg, argc, argv)) {
        config_free(&cfg);
        return 1;
    }

    // --- LOAD LOCAL RECORDS ---
    local_records *r = local_records_create(1);
    if (!r) {
        printf("Failed to create empty local records list\n");
        return 1;
    }

    if (cfg.local_records) {
        const int local_load_status = load_local_records(cfg.local_records, r);
        if (local_load_status < 0) {
            printf("Failed to load local records\n");
            return 1;
        }
    }

    // --- LOAD BLOCKLISTS ---
    blocklist *l = blocklist_create(8);
    if (!l) {
        printf("Failed to create empty blocklist\n");
        return 1;
    }

    for (size_t i = 0; i < cfg.blocklist_count; i++) {
        if (blocklist_load(cfg.blocklists[i], l) < 0) {
            printf("Failed to load blocklist %s\n", cfg.blocklists[i]);
            return 1;
        }
    }

    // --- OPEN DATABASE ---
    sqlite3 *conn = open_db(cfg.database);
    if (!conn) {
        printf("Failed to open database %s\n", cfg.database);
        return 1;
    }
    if (popular_init(conn) != SQLITE_OK) {
        close_db();
        return 1;
    }
    if (cfg.query_log && query_log_init(conn) != SQLITE_OK) {
        popular_close();
        close_db();
        return 1;
    }

    // --- BEGIN LISTENING ---
    const int status = network_listen(&cfg, l, r);

    query_log_close(); // Does nothing if query logging is off
    popular_close();
    close_db();
    config_free(&cfg);
    return status;
}
