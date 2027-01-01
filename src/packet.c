#include "packet.h"

#include <stdarg.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#define MAX_NAME_ENTRIES 64

// BIT READING & WRITING
typedef struct {
    uint8_t *buf; // buffer to write to
    size_t size;  // bytes
    size_t bit;   // current position, in bits
    bool ok;      // false if we ran past the end
} bit_writer;

typedef struct {
    const uint8_t *buf; // buffer to read from
    size_t size;        // bytes
    size_t bit;         // current position, in bits
    bool ok;            // false if we ran past the end
} bit_reader;

typedef struct {
    const char *suffix;
    uint16_t offset;
} name_entry;

typedef struct {
    name_entry entries[MAX_NAME_ENTRIES];
    size_t count;
} name_table;

// Returns the next `count` bits from the buffer in r, clearing r->ok if it runs out
static uint32_t read_bits(bit_reader *r, const unsigned count) {
    uint32_t value = 0;
    for (unsigned i = 0; i < count; i++) {
        const size_t byte = r->bit / 8;
        const unsigned shift = 7 - r->bit % 8;

        if (byte >= r->size) {
            r->ok = false;
            return 0;
        } // exceeded size
        value = (value << 1) | ((r->buf[byte] >> shift) & 1);
        r->bit++;
    }
    return value;
}

// Writes the lowest `count` bits of value to the buffer in w, clearing w->ok if it runs out of space
static void write_bits(bit_writer *w, const uint32_t value, const unsigned count) {
    for (int i = (int)count - 1; i >= 0; i--) {
        const size_t byte = w->bit / 8;
        const unsigned shift = 7 - w->bit % 8;
        if (byte >= w->size) {
            w->ok = false;
            return;
        } // exceeded size
        if ((value >> i) & 1) {
            w->buf[byte] |= 1u << shift;
        } else {
            w->buf[byte] &= ~(1u << shift);
        }

        w->bit++;
    }
}

// Reads a hostname from the buffer in r into out, following any compression pointers
static void read_name(bit_reader *r, char *out, const size_t out_size) {
    size_t n = 0;
    size_t resume = 0;
    int jumps = 0;

    for (;;) {
        const uint8_t len = read_bits(r, 8);
        if (!r->ok || len == 0) break;
        if ((len & 0xC0) == 0xC0) {
            const size_t offset = ((len & 0x3F) << 8) | read_bits(r, 8);
            if (jumps == 0) resume = r->bit;
            if (++jumps > 16) {
                r->ok = false;
                break;
            }
            r->bit = offset * 8;
            continue;
        }

        if (len > 63) {
            r->ok = false;
            break;
        }
        if (n + len + 2 > out_size) {
            r->ok = false;
            break;
        }
        if (n) out[n++] = '.';

        for (uint8_t i = 0; i < len; i++)
            out[n++] = (char)read_bits(r, 8);
    }
    out[n] = '\0';
    if (jumps) r->bit = resume;
}

// Remembers that the name in was written at p_offset, so later copies can point to it
// Does nothing if the offset is too big for a pointer or the table is full
static void name_table_add(name_table *t, const char *in, const size_t p_offset) {
    if (p_offset > 0x3FFF) return; // maximum pointer
    const name_entry e = {.offset = p_offset, .suffix = in};

    const size_t max_count = sizeof t->entries / sizeof e;
    if (t->count >= max_count) return;

    t->entries[t->count] = e;
    t->count++;
}

// Writes a hostname to the buffer in w as DNS labels, without using compression
static void write_name(bit_writer *w, const char *in) {
    while (*in) {
        const size_t len = strcspn(in, ".");
        if (len == 0 || len > 63) {
            w->ok = false;
            return;
        }
        write_bits(w, len, 8);
        for (size_t i = 0; i < len; i++) {
            write_bits(w, tolower((unsigned char)in[i]), 8);
        }
        in += len;
        if (*in == '.') in++;
    }
    write_bits(w, 0, 8);
}

// Writes name into out as uncompressed DNS labels (e.g. for a record's rdata)
// Returns the number of bytes written, or -1 if a label is empty or too long, or it doesn't fit
int name_to_wire(const char *name, uint8_t *out, const size_t out_size) {
    bit_writer w = {.buf = out, .size = out_size, .bit = 0, .ok = true};
    write_name(&w, name);
    return w.ok ? (int)(w.bit / 8) : -1;
}

// Returns the entry for a name already written that matches in (ignoring case), or NULL if there isn't one
static const name_entry *find_name_occurrence(const name_table *t, const char *in) {
    for (size_t i = 0; i < t->count; i++) {
        if (strcasecmp(t->entries[i].suffix, in) == 0) {
            return &t->entries[i];
        }
    }
    return NULL;
}

// Writes a hostname to the buffer in w as DNS labels, replacing the longest already written suffix with a pointer to it
static void write_compressed_name(bit_writer *w, name_table *t, const char *in) {
    while (*in) {
        const size_t len = strcspn(in, ".");
        if (len == 0 || len > 63) {
            w->ok = false;
            return;
        }
        const name_entry *n = find_name_occurrence(t, in);
        if (n) {
            write_bits(w, 0xC000 | n->offset, 16);
            return;
        }
        name_table_add(t, in, w->bit / 8);

        write_bits(w, len, 8);
        for (size_t i = 0; i < len; i++) {
            write_bits(w, (uint8_t)in[i], 8);
        }
        in += len;
        if (*in == '.') in++;
    }
    write_bits(w, 0, 8);
}

// Copies a hostname from r to w, expanding any compression pointers
static void copy_name(bit_reader *r, bit_writer *w) {
    char name[256];
    read_name(r, name, sizeof name);
    write_name(w, name);
}

// Reads a record's RDATA from r into a newly allocated rec->rdata
// Names are expanded, as compression pointers only make sense inside the original packet
static void read_rdata(bit_reader *r, dns_record *rec) {
    const size_t end = r->bit + (size_t)rec->rdlength * 8;
    uint8_t tmp[600];
    bit_writer w = {.buf = tmp, .size = sizeof tmp, .bit = 0, .ok = true};

    switch (rec->type) {
    case DNS_TYPE_NS:
    case DNS_TYPE_CNAME:
    case DNS_TYPE_PTR:
        copy_name(r, &w);
        break;

    case DNS_TYPE_MX:
        write_bits(&w, read_bits(r, 16), 16);
        copy_name(r, &w);
        break;

    case DNS_TYPE_SOA:
        copy_name(r, &w);
        copy_name(r, &w);
        for (int i = 0; i < 5; i++) {
            write_bits(&w, read_bits(r, 32), 32);
        }
        break;

    default:
        rec->rdata = malloc(rec->rdlength);
        if (!rec->rdata && rec->rdlength != 0) {
            r->ok = false;
            return;
        }
        for (uint16_t i = 0; i < rec->rdlength; i++) {
            rec->rdata[i] = read_bits(r, 8);
        }
        return;
    }

    if (!r->ok || !w.ok || r->bit != end) {
        r->ok = false;
        return;
    }

    rec->rdlength = w.bit / 8;
    rec->rdata = malloc(rec->rdlength);
    if (!rec->rdata) {
        r->ok = false;
        return;
    }
    memcpy(rec->rdata, tmp, rec->rdlength);
}

// Reads a name from rdata (rdlength bytes long) into out. Returns a success bool
bool rdata_name(const uint8_t *rdata, const uint16_t rdlength, char *out, const size_t out_size) {
    bit_reader r = {.buf = rdata, .size = rdlength, .bit = 0, .ok = true};
    read_name(&r, out, out_size);
    return r.ok;
}

// Reads a name from the record's rdata into out. Returns a success bool
bool record_rdata_name(const dns_record *rec, char *out, const size_t out_size) {
    return rdata_name(rec->rdata, rec->rdlength, out, out_size);
}

// Returns the pointer at the start of the second label in the name
const char *strip_label(const char *name) {
    const size_t lbl_len = strcspn(name, ".");
    if (lbl_len == 0 || lbl_len > 63 || name[lbl_len] == '\0') return NULL;

    const char *new_n = name + lbl_len + 1;
    if (*new_n == '\0') return NULL;
    return new_n;
}

// Returns true if name is in the zone
bool name_in_zone(const char *name, const char *zone) {
    if (strlen(zone) == 0) return true;

    const char *stripped = name;
    while (stripped != NULL) {
        if (strcasecmp(stripped, zone) == 0) return true;
        stripped = strip_label(stripped);
    }
    return false;
}

// Returns true if rec is an A or AAAA record for one of the nameservers named by the packet's authority NS records
bool is_glue(const dns_packet *p, const dns_record *rec) {
    if (rec->type != DNS_TYPE_A && rec->type != DNS_TYPE_AAAA) return false;

    for (int i = 0; i < p->ns_count; i++) {
        char ns_name[256];
        if (p->authority[i].type != DNS_TYPE_NS) continue;
        if (!record_rdata_name(&p->authority[i], ns_name, sizeof ns_name)) continue;
        if (strcasecmp(rec->name, ns_name) == 0) return true;
    }
    return false;
}

// Reads a single record from r into rec
static void read_record(bit_reader *r, dns_record *rec) {
    read_name(r, rec->name, sizeof rec->name);

    rec->type = read_bits(r, 16);
    rec->class = read_bits(r, 16);
    rec->ttl = read_bits(r, 32);
    rec->rdlength = read_bits(r, 16);

    read_rdata(r, rec);
}

// Returns a newly allocated list of `count` records read from r, or NULL if allocation fails
static dns_record *read_records(bit_reader *r, const uint16_t count) {
    const size_t remaining = r->size - r->bit / 8;
    if (count > (remaining / 11)) {
        r->ok = false;
        return NULL;
    }
    dns_record *records = calloc(count, sizeof *records);
    if (!records && count != 0) {
        r->ok = false;
        return NULL;
    }

    for (uint16_t i = 0; i < count && r->ok; i++) {
        read_record(r, &records[i]);
    }

    return records;
}

// Writes a record to a packet buffer
static void write_record(bit_writer *w, name_table *t, const dns_record *rec) {
    write_compressed_name(w, t, rec->name);
    write_bits(w, rec->type, 16);
    write_bits(w, rec->class, 16);
    write_bits(w, rec->ttl, 32);
    write_bits(w, rec->rdlength, 16);

    for (uint16_t i = 0; i < rec->rdlength; i++) {
        write_bits(w, rec->rdata[i], 8);
    }
}

// Writes a list of records to a packet buffer
static void write_records(bit_writer *w, name_table *t, const dns_record *records, const uint16_t count) {
    for (uint16_t i = 0; i < count && w->ok; i++) {
        write_record(w, t, &records[i]);
    }
}

// DNS PACKET HANDLING
//  Parses an entire packet buffer into p. Returns the number of bytes read, or -1 if it's malformed
//  p must be passed to free_dns_packet afterwards, even on failure
int parse_dns_packet(const uint8_t *buf, const size_t buf_size, dns_packet *p) {
    memset(p, 0, sizeof *p); // Zero packet data
    bit_reader r = {.buf = buf, .size = buf_size, .bit = 0, .ok = true};

    // HEADER
    p->id = read_bits(&r, 16);
    p->qr = read_bits(&r, 1);
    p->opcode = read_bits(&r, 4);
    p->aa = read_bits(&r, 1);
    p->tc = read_bits(&r, 1);
    p->rd = read_bits(&r, 1);
    p->ra = read_bits(&r, 1);
    read_bits(&r, 1); // Z (reserved)
    p->ad = read_bits(&r, 1);
    p->cd = read_bits(&r, 1);
    p->rcode = read_bits(&r, 4);
    p->qd_count = read_bits(&r, 16);
    p->an_count = read_bits(&r, 16);
    p->ns_count = read_bits(&r, 16);
    p->ar_count = read_bits(&r, 16);

    // QUESTION
    dns_question new_question = {0};
    read_name(&r, new_question.name, sizeof new_question.name);
    new_question.type = read_bits(&r, 16);
    new_question.class = read_bits(&r, 16);
    p->question = new_question;

    // RECORDS
    p->answers = read_records(&r, p->an_count);
    p->authority = read_records(&r, p->ns_count);
    p->additional = read_records(&r, p->ar_count);

    return r.ok ? (int)((r.bit + 7) / 8) : -1;
}

// Serialises p into buf. Returns the packet's length in bytes, or -1 on failure
int create_dns_packet(uint8_t *buf, const size_t buf_size, const dns_packet *p) {
    bit_writer w = {.buf = buf, .size = buf_size, .bit = 0, .ok = true};
    name_table t = {0};
    memset(buf, 0, 12);

    // HEADER
    write_bits(&w, p->id, 16);
    write_bits(&w, p->qr, 1);
    write_bits(&w, p->opcode, 4);
    write_bits(&w, p->aa, 1);
    write_bits(&w, p->tc, 1);
    write_bits(&w, p->rd, 1);
    write_bits(&w, p->ra, 1);
    write_bits(&w, 0, 1); // Z (reserved)
    write_bits(&w, p->ad, 1);
    write_bits(&w, p->cd, 1);
    write_bits(&w, p->rcode, 4);
    write_bits(&w, p->qd_count, 16);
    write_bits(&w, p->an_count, 16);
    write_bits(&w, p->ns_count, 16);
    write_bits(&w, p->ar_count, 16);

    // QUESTION
    write_compressed_name(&w, &t, p->question.name);
    write_bits(&w, p->question.type, 16);
    write_bits(&w, p->question.class, 16);

    // RECORDS
    write_records(&w, &t, p->answers, p->an_count);
    write_records(&w, &t, p->authority, p->ns_count);
    write_records(&w, &t, p->additional, p->ar_count);

    return w.ok ? (int)((w.bit + 7) / 8) : -1;
}

// Frees a list of records and their rdata
void free_records(dns_record *records, const uint16_t count) {
    if (!records) return;
    for (uint16_t i = 0; i < count; i++) {
        free(records[i].rdata);
    }
    free(records);
}

// Frees all of a packet's records. p itself isn't freed
void free_dns_packet(dns_packet *p) {
    free_records(p->answers, p->an_count);
    free_records(p->authority, p->ns_count);
    free_records(p->additional, p->ar_count);
    p->answers = NULL;
    p->authority = NULL;
    p->additional = NULL;
}

// Appends a TXT record for q to p's answers, with text formatted like printf
// Returns 0 on success, or -1 if the text is over 255 bytes or memory couldn't be allocated
int add_txt_answer_record(dns_question *q, dns_packet *p, const char *fmt, ...) {
    char txt[256];
    va_list args;
    va_start(args, fmt);
    const int n = vsnprintf(txt, sizeof txt, fmt, args);
    va_end(args);
    if (n < 0 || n > 255) return -1;
    const size_t txt_len = (size_t)n;

    dns_record *new_records = realloc(p->answers, (p->an_count + 1) * sizeof (dns_record));
    if (!new_records) return -1;
    p->answers = new_records;

    dns_record *r = &p->answers[p->an_count];
    strcpy(r->name, q->name);
    r->class = q->class;
    r->type = DNS_TYPE_TXT;
    r->ttl = 0;

    r->rdlength = txt_len + 1;
    r->rdata = malloc(txt_len + 1);
    if (!r->rdata) return -1;
    r->rdata[0] = txt_len;
    memcpy(r->rdata + 1, txt, txt_len);
    p->an_count++;
    return 0;
}

// PRINTING
// Used for debugging: prints all fields in a DNS record (e.g. additional, authority)
void print_record(const dns_record *r, char *name) {
    printf("\n%s:\n", name);
    printf("Name: %s\n", r->name);
    printf("Type: %u\n", r->type);
    printf("Class: %u\n", r->class);
    printf("TTL: %u\n", r->ttl);
    printf("Resource Length: %u\n", r->rdlength);
    char ip[INET6_ADDRSTRLEN];
    if (r->type == 1 && r->rdlength == 4) { // A
        printf("Resource Data: %s\n", inet_ntop(AF_INET, r->rdata, ip, sizeof ip));
    } else if (r->type == 28 && r->rdlength == 16) { // AAAA
        printf("Resource Data: %s\n", inet_ntop(AF_INET6, r->rdata, ip, sizeof ip));
    } else {
        printf("Resource Data: ");
        for (uint16_t i = 0; i < r->rdlength; i++)
            printf("%02x ", r->rdata[i]);
        printf("\n");
    }
}

// Used for debugging: prints all fields in a DNS packet
void print_dns_packet(const dns_packet *p) {
    printf("Header: \n");
    printf("ID: %u\n", p->id);
    printf("Query/response: %d\n", p->qr);
    printf("Opcode: %d\n", p->opcode);
    printf("Authoritive Answer: %d\n", p->aa);
    printf("Truncate Flag: %d\n", p->tc);
    printf("Recursion Desired: %d\n", p->rd);
    printf("Recursion Available: %d\n", p->ra);
    printf("Authenticated Data: %d\n", p->ad);
    printf("Checking Disabled: %d\n", p->cd);
    printf("Error Code: %d\n", p->rcode);
    printf("Question Count: %u\n", p->qd_count);
    printf("Answer Record Count: %u\n", p->an_count);
    printf("Authority Record Count: %u\n", p->ns_count);
    printf("Additional Record Count: %u\n", p->ar_count);

    if (p->qd_count == 1) {
        printf("\nQuestion: \n");
        printf("Name: %s\n", p->question.name);
        printf("Type: %u\n", p->question.type);
        printf("Class: %u\n", p->question.class);
    }

    for (int i = 0; i < p->an_count; i++) {
        print_record(&p->answers[i], "Answer Record");
    }

    for (int i = 0; i < p->ns_count; i++) {
        print_record(&p->authority[i], "Authority Record");
    }

    for (int i = 0; i < p->ar_count; i++) {
        print_record(&p->additional[i], "Additional Record");
    }
}
