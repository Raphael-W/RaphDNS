#include "config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define DEFAULT_PORT 53
#define DEFAULT_INTERFACE "127.0.0.1"

// Private ranges and loopback, so by default only local clients get answers and this isn't an open resolver
static const char *const DEFAULT_ALLOWED[] = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"};
#define DEFAULT_ALLOWED_COUNT (sizeof DEFAULT_ALLOWED / sizeof *DEFAULT_ALLOWED)

static bool config_subnet_parse(const char *value, config_subnet *out);

// Fills c with the built-in defaults, which the config file and command line can then override
// Returns false if they couldn't be allocated
bool config_init(config *c) {
    *c = (config){.port = DEFAULT_PORT};
    c->interface = strdup(DEFAULT_INTERFACE);
    c->counts_file = strdup(DEFAULT_COUNTS_FILE);
    c->database = strdup(DEFAULT_DATABASE);
    c->blocklists = malloc(sizeof *c->blocklists);
    if (c->blocklists) {
        c->blocklists[0] = strdup(DEFAULT_BLOCKLIST);
        c->blocklist_count = 1;
    }
    c->blocklists_inherited = true;

    c->allowed = malloc(DEFAULT_ALLOWED_COUNT * sizeof *c->allowed);
    if (c->allowed) {
        for (size_t i = 0; i < DEFAULT_ALLOWED_COUNT; i++) config_subnet_parse(DEFAULT_ALLOWED[i], &c->allowed[c->allowed_count++]);
    }
    c->allowed_inherited = true;
    return c->interface && c->counts_file && c->database && c->blocklists && c->blocklists[0] && c->allowed;
}

// Frees every blocklist path, leaving c with none
static void free_blocklists(config *c) {
    for (size_t i = 0; i < c->blocklist_count; i++) free(c->blocklists[i]);
    free(c->blocklists);
    c->blocklists = NULL;
    c->blocklist_count = 0;
}

// Frees everything c allocated
void config_free(config *c) {
    free(c->interface);
    free(c->local_records);
    free(c->counts_file);
    free(c->database);
    free_blocklists(c);
    free(c->allowed);
    *c = (config){0};
}

// Marks the end of a layer (defaults or the config file), so lists given by the next layer replace these
void config_end_layer(config *c) {
    c->blocklists_inherited = true;
    c->allowed_inherited = true;
}

// Returns the port as an int so that -1 can signal an invalid port
static int parse_port(const char *port_str) {
    char *end;
    errno = 0;
    long long_p = strtol(port_str, &end, 10);

    if (end == port_str) return -1;              // no digits at all ("abc", "")
    if (*end != '\0') return -1;                 // trailing junk ("12abc")
    if (errno == ERANGE) return -1;              // overflowed long
    if (long_p < 1 || long_p > 65535) return -1; // outside of port range (uint16)

    return (int)long_p;
}

// Reads a subnet like 192.168.1.0/24 into out. A bare address is a /32, matching only itself
// Returns whether value was valid
static bool config_subnet_parse(const char *value, config_subnet *out) {
    char address[INET_ADDRSTRLEN];
    const char *slash = strchr(value, '/');
    const size_t address_len = slash ? (size_t)(slash - value) : strlen(value);
    if (address_len >= sizeof address) return false;
    memcpy(address, value, address_len);
    address[address_len] = '\0';
    if (inet_pton(AF_INET, address, &out->network) != 1) return false;

    out->prefix_len = 32;
    if (slash) {
        const char *digits = slash + 1;
        char *end;
        if (!isdigit((unsigned char)*digits)) return false; // strtol would accept a sign or whitespace
        const long prefix_len = strtol(digits, &end, 10);
        if (*end != '\0' || prefix_len > 32) return false;
        out->prefix_len = (int)prefix_len;
    }
    return true;
}

// Returns 1 for yes, 0 for no, or -1 if value is neither
static int parse_bool(const char *value) {
    if (strcasecmp(value, "yes") == 0) return 1;
    if (strcasecmp(value, "no") == 0) return 0;
    return -1;
}

// Returns a copy of path, joined onto base_dir if it's relative and base_dir isn't NULL
// Config file paths are relative to the file, so it works whatever directory the server starts in
static char *resolve_path(const char *path, const char *base_dir) {
    if (!base_dir || path[0] == '/') return strdup(path);

    const size_t len = strlen(base_dir) + 1 + strlen(path) + 1;
    char *joined = malloc(len);
    if (joined) snprintf(joined, len, "%s/%s", base_dir, path);
    return joined;
}

// Replaces *field with a copy of the path value
static const char *set_path(char **field, const char *value, const char *base_dir) {
    if (*value == '\0') return "path is empty";
    char *path = resolve_path(value, base_dir);
    if (!path) return "out of memory";
    free(*field);
    *field = path;
    return NULL;
}

// Adds a blocklist, first clearing any inherited from an earlier layer
static const char *add_blocklist(config *c, const char *value, const char *base_dir) {
    if (*value == '\0') return "path is empty";
    if (c->blocklists_inherited) {
        free_blocklists(c);
        c->blocklists_inherited = false;
    }

    char *path = resolve_path(value, base_dir);
    if (!path) return "out of memory";
    char **grown = realloc(c->blocklists, (c->blocklist_count + 1) * sizeof *grown);
    if (!grown) {
        free(path);
        return "out of memory";
    }
    c->blocklists = grown;
    c->blocklists[c->blocklist_count++] = path;
    return NULL;
}

// Adds an allowed subnet, first clearing any inherited from an earlier layer
static const char *add_allowed(config *c, const char *value) {
    config_subnet s;
    if (!config_subnet_parse(value, &s)) return "must be an IPv4 address or subnet, like 192.168.1.0/24";
    if (c->allowed_inherited) {
        c->allowed_count = 0;
        c->allowed_inherited = false;
    }

    config_subnet *grown = realloc(c->allowed, (c->allowed_count + 1) * sizeof *grown);
    if (!grown) return "out of memory";
    c->allowed = grown;
    c->allowed[c->allowed_count++] = s;
    return NULL;
}

// Sets one option, the same way for the config file and the command line
// Relative paths are joined onto base_dir, or left as they are if it's NULL
// Returns NULL on success, or why the value was rejected
const char *config_set(config *c, const char *key, const char *value, const char *base_dir) {
    if (strcmp(key, "verbose") == 0) {
        const int b = parse_bool(value);
        if (b < 0) return "must be yes or no";
        c->verbose = b;
        return NULL;
    }

    if (strcmp(key, "query-log") == 0) {
        const int b = parse_bool(value);
        if (b < 0) return "must be yes or no";
        c->query_log = b;
        return NULL;
    }

    if (strcmp(key, "port") == 0) {
        const int port = parse_port(value);
        if (port < 0) return "must be between 1-65535";
        c->port = port;
        return NULL;
    }

    if (strcmp(key, "interface") == 0) {
        struct in_addr tmp;
        if (inet_pton(AF_INET, value, &tmp) != 1) return "not a valid IPv4 address";
        char *copy = strdup(value);
        if (!copy) return "out of memory";
        free(c->interface);
        c->interface = copy;
        return NULL;
    }

    if (strcmp(key, "local-records") == 0) return set_path(&c->local_records, value, base_dir);
    if (strcmp(key, "counts-file") == 0) return set_path(&c->counts_file, value, base_dir);
    if (strcmp(key, "database") == 0) return set_path(&c->database, value, base_dir);
    if (strcmp(key, "blocklist") == 0) return add_blocklist(c, value, base_dir);
    if (strcmp(key, "allow") == 0) return add_allowed(c, value);

    return "unknown option";
}

// Returns s with leading and trailing whitespace removed, trimming in place
static char *trim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) end--;
    *end = '\0';
    return s;
}

// Reads "key: value" lines from path into c. # starts a comment, and a value can be wrapped 
// in double quotes. Repeating a key overrides it, except blocklist, where each line adds one
// Returns 0 on success, or -1 if the file can't be read or has an invalid line (printing why)
int config_load(config *c, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }

    // Relative paths in the file are relative to the file's directory
    char dir_buf[PATH_MAX];
    snprintf(dir_buf, sizeof dir_buf, "%s", path); // dirname may modify its argument, so it gets a copy
    const char *base_dir = dirname(dir_buf);

    int status = 0;
    char line[1024];
    int line_no = 0;
    while (fgets(line, sizeof line, f)) {
        line_no++;
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';

        char *key = trim(line);
        if (*key == '\0') continue; // Blank line

        char *colon = strchr(key, ':');
        if (!colon) {
            fprintf(stderr, "%s:%d: expected \"key: value\"\n", path, line_no);
            status = -1;
            continue;
        }
        *colon = '\0';
        key = trim(key);
        char *value = trim(colon + 1);

        // Quotes allow a value with spaces at either end
        const size_t len = strlen(value);
        if (len >= 2 && value[0] == '"' && value[len - 1] == '"') {
            value[len - 1] = '\0';
            value++;
        }

        const char *error = config_set(c, key, value, base_dir);
        if (error) {
            fprintf(stderr, "%s:%d: %s: %s\n", path, line_no, key, error);
            status = -1;
        }
    }

    fclose(f);
    return status;
}

// Returns NULL if path can be read, or why not
const char *check_readable(const char *path) {
    if (*path == '\0') return "path is empty";
    if (access(path, R_OK) != 0) return strerror(errno);
    return NULL;
}

// Returns NULL if path can be written, and read back if it already exists, or why not
// Writing goes through path.tmp, renamed over path, so the directory must be writable rather than the file
const char *check_writable(const char *path) {
    if (*path == '\0') return "path is empty";

    char dir[PATH_MAX];
    if (strlen(path) + strlen(".tmp") >= sizeof dir) return "path is too long";
    strcpy(dir, path); // dirname may modify its argument, so it gets a copy

    if (access(dirname(dir), W_OK | X_OK) != 0) return strerror(errno);

    // A missing file is fine, as it's created at the first save
    if (access(path, F_OK) == 0 && access(path, R_OK) != 0) return strerror(errno);
    return NULL;
}

// Checks every file the config names can be used, so the server fails at startup rather than later
// Returns whether they all can, printing why for each one that can't
bool config_check_files(const config *c) {
    bool ok = true;
    const char *error;

    if (c->local_records && (error = check_readable(c->local_records))) {
        fprintf(stderr, "Invalid local records file %s: %s\n", c->local_records, error);
        ok = false;
    }
    if ((error = check_writable(c->counts_file))) {
        fprintf(stderr, "Invalid query counts file %s: %s\n", c->counts_file, error);
        ok = false;
    }
    error = check_writable(c->database);
    // SQLite also writes to the file itself, and opens it read-only without an error if it can't
    if (!error && access(c->database, F_OK) == 0 && access(c->database, W_OK) != 0) error = strerror(errno);
    if (error) {
        fprintf(stderr, "Invalid database %s: %s\n", c->database, error);
        ok = false;
    }
    for (size_t i = 0; i < c->blocklist_count; i++) {
        if ((error = check_readable(c->blocklists[i]))) {
            fprintf(stderr, "Invalid blocklist %s: %s\n", c->blocklists[i], error);
            ok = false;
        }
    }
    return ok;
}

// Returns whether ip is in subnet s, comparing only the first prefix_len bits
bool config_subnet_contains(const config_subnet s, const struct in_addr ip) {
    if (s.prefix_len <= 0) return true; // Shifting by 32 below would be undefined
    const uint32_t mask = htonl(UINT32_MAX << (32 - s.prefix_len));
    return (ip.s_addr & mask) == (s.network.s_addr & mask);
}

// Returns whether a client at ip is allowed to make queries
bool config_allows(const config *c, const struct in_addr ip) {
    for (size_t i = 0; i < c->allowed_count; i++) {
        if (config_subnet_contains(c->allowed[i], ip)) return true;
    }
    return false;
}
