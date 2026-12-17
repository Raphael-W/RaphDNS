#ifndef DNS_CHAOS_H
#define DNS_CHAOS_H

#include "packet.h"

// Result of chaos_get_reply. Values above CHAOS_NOT_CHAOS mean a reply was built
typedef enum {
    CHAOS_ERROR = -1,    // allocation failed
    CHAOS_ANSWER = 0,    // reply has a TXT answer
    CHAOS_NO_DATA = 1,   // known name, but type isn't TXT
    CHAOS_REFUSED = 2,   // CH class, but not a name we answer
} chaos_status;

chaos_status chaos_get_reply(dns_packet *packet, dns_packet *reply);

#endif // DNS_CHAOS_H
