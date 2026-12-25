#ifndef DNS_CONFIG_H
#define DNS_CONFIG_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>

// An IPv4 subnet like 192.168.1.0/24
typedef struct {
    struct in_addr network;
    int prefix_len; // 0-32
} config_subnet;

// Settings for the server, built up from defaults, then the config file, then command-line flags
// Each layer overrides the one before it. All strings are owned by the config and freed by config_free
typedef struct {
    bool verbose;           // Log every query
    int port;               // Port to listen on
    char *interface;        // IPv4 address to bind to
    char *local_records;    // Hosts-style file of local records, or NULL for none
    char *counts_file;      // File the popular query counts are saved to
    char *database;         // SQLite database everything persistent is saved to
    bool query_log;         // Save every query to the database
    char **blocklists;      // Blocklist files, one domain per line
    size_t blocklist_count;
    bool blocklists_inherited; // Set while the blocklists came from an earlier layer, so the next layer replaces them
    config_subnet *allowed;           // Clients that get answers. Anyone else's queries are dropped
    size_t allowed_count;
    bool allowed_inherited; // Set while the allowed subnets came from an earlier layer, so the next layer replaces them
} config;

bool config_init(config *c);
void config_free(config *c);
const char *config_set(config *c, const char *key, const char *value, const char *base_dir);
void config_end_layer(config *c);
int config_load(config *c, const char *path);
bool config_check_files(const config *c);
bool config_subnet_contains(config_subnet s, struct in_addr ip);
bool config_allows(const config *c, struct in_addr ip);
const char *check_readable(const char *path);
const char *check_writable(const char *path);

#endif // DNS_CONFIG_H
