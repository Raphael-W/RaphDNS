#include "stats.h"
#include "helpers.h"
#include <stdio.h>
#include <time.h>

#ifdef __APPLE__
#include <mach/mach.h>
#endif

static time_t start_time = 0;
static size_t query_count = 0;
static size_t resolve_count = 0;
static size_t cache_count = 0;
static size_t prefetch_count = 0;
static size_t block_count = 0;
static size_t local_count = 0;
static time_t total_cache_response_time = 0;
static time_t total_resolve_response_time = 0;

// === SETTERS ===
void set_start_time(void) { start_time = now_seconds(); }
void inc_query_count(void) { query_count++; }
void inc_resolve_count(void) { resolve_count++; }
void inc_cache_count(void) { cache_count++; }
void inc_prefetch_count(void) { prefetch_count++; }
void inc_block_count(void) { block_count++; }
void inc_local_count(void) { local_count++; }
void add_cache_response_time(time_t time) { total_cache_response_time += time; }
void add_resolve_response_time(time_t time) { total_resolve_response_time += time; }

// === GETTERS ===
time_t get_uptime(void) { return now_seconds() - start_time; }
size_t get_query_count(void) { return query_count; }
size_t get_resolve_count(void) { return resolve_count; }
size_t get_cache_count(void) { return cache_count; }
size_t get_prefetch_count(void) { return prefetch_count; }
size_t get_block_count(void) { return block_count; }
size_t get_local_count(void) { return local_count; }
time_t get_total_cache_response_time(void) { return total_cache_response_time; }
time_t get_total_resolve_response_time(void) { return total_resolve_response_time; }
time_t get_avg_cache_response_time(void) {
    if (cache_count == 0) return 0;
    return total_cache_response_time / cache_count;
}
time_t get_avg_resolve_response_time(void) {
    if (resolve_count == 0) return 0;
    return total_resolve_response_time / resolve_count;
}
// Returns the current memory usage in bytes, or 0 if it can't be read
size_t get_memory(void) {
#ifdef __APPLE__
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) return 0;
    return (size_t)info.phys_footprint;
#elif defined(__linux__)
    FILE *file = fopen("/proc/self/status", "r");
    if (file == NULL) return 0;
    char line[256];
    size_t kb = 0;
    while (fgets(line, sizeof line, file) != NULL) {
        if (sscanf(line, "VmRSS: %zu kB", &kb) == 1) break;
    }
    fclose(file);
    return kb * 1024;
#else
    return 0;
#endif
}

// === PERCENTAGES ===
static double percent(const size_t part, const size_t whole) {
    if (whole == 0) return 0;
    return 100.0 * (double)part / (double)whole;
}

// Percentages of all queries
double get_resolve_percent(void) { return percent(resolve_count, query_count); }
double get_cache_percent(void) { return percent(cache_count, query_count); }
double get_block_percent(void) { return percent(block_count, query_count); }
double get_local_percent(void) { return percent(local_count, query_count); }
// Percentage of cache hits that were prefetched
double get_prefetch_percent(void) { return percent(prefetch_count, cache_count); }
double get_cache_hit_percent(void) { return percent(cache_count, resolve_count + cache_count); }

// === FORMATTING ===
// Writes the uptime as e.g. "3d 4h 12m 5s", leaving out leading units that are 0
// Returns the number of characters written, as snprintf does
int format_uptime(char *out, const size_t out_size) {
    const long long total = (long long)get_uptime();
    const long long days = total / 86400;
    const long long hours = total % 86400 / 3600;
    const long long minutes = total % 3600 / 60;
    const long long seconds = total % 60;

    if (days > 0) return snprintf(out, out_size, "%lldd %lldh %lldm %llds", days, hours, minutes, seconds);
    if (hours > 0) return snprintf(out, out_size, "%lldh %lldm %llds", hours, minutes, seconds);
    if (minutes > 0) return snprintf(out, out_size, "%lldm %llds", minutes, seconds);
    return snprintf(out, out_size, "%llds", seconds);
}
