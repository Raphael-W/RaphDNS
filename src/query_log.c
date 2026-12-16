#include "query_log.h"
#include "helpers.h"
#include "packet.h"

#include <stdio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>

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
void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose) {
    if (!verbose) return;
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

    char prefix[96];
    snprintf(prefix, sizeof prefix, "%s%6s  %-15s  ", timestamp, dur, client_address);

    log_message(prefix, colour, "%-9s %-7s %s%s%s%s", status, type, name,
                bracket ? " (" : "", detail ? detail : "", bracket ? ")" : "");
}
