# RaphDNS: a Recursive DNS Resolver

![Query log from running with -v, showing resolved, cached, blocked and rejected queries](docs/screenshot.png)

## Features
- Resolves from the root servers
- Blocks ads, trackers and malware using [HaGeZi's Multi PRO](https://github.com/hagezi/dns-blocklists) blocklist of around 250,000 domains
- Answers local names like `nas.home.arpa` from a hosts-style file, including reverse lookups
- Caches answers until their TTL expires
- Prefetches popular domains before they expire, so they can be answered from the cache
- Handles many lookups at once on a single thread
- Uses only ~15MB of memory
- Logs every query with `-v`, colour-coded by outcome
- Saves every query to an SQLite database with `-q`, written in batches every few seconds

## How it works

When a query arrives, the server checks the blocklist, then the cache, and only then starts a lookup from the root.

**Packet parsing:** A bounds-checked bit reader and writer handle the DNS wire format, so malformed packets are rejected rather than read out of bounds. Compression pointers are followed with a jump limit, which stops a crafted packet from causing an infinite loop.

**Recursive resolution:** Each lookup moves from the root to the TLD to the authoritative server, trying the next server on a timeout or error. It also follows CNAME chains and resolves nameservers that arrive without glue records as child lookups. A query budget shared across each lookup stops circular dependencies from recursing forever.

**Event loop:** A single thread uses `poll()` and non-blocking sockets to handle many lookups at once, so a slow nameserver never holds up other clients. In-flight queries are kept in a fixed-size table, each with its own timeout. Replies are only accepted if the query ID, source address and question all match, which makes spoofing harder.

**Cache:** A chained hash table using FNV-1a, which grows as it fills. Entries are keyed on name, type and class, ignoring case in the name. TTLs count down while a response is cached, and expired entries are evicted during lookups. Popular domains, ranked by a query count that decays over time, are prefetched shortly before they expire, and the counts are saved to disk so they survive restarts.

**Domain blocking:** Blocklists are loaded at startup into an open-addressing hash table. Each lookup checks the name and all of its parent domains, so blocking `example.com` also blocks `ads.example.com`. CNAME targets are checked too, which catches trackers hidden behind a first-party subdomain. Blocked names get an `NXDOMAIN` response.

## Getting started

Requires CMake 3.20+ and a C17 compiler. Developed on macOS, and tested on macOS and Debian.

```sh
cmake -S . -B build
cmake --build build
sudo ./build/dns    # Port 53 requires root
```

Then, from another terminal:

```sh
dig @127.0.0.1 example.com
```

### Options

| Option         | Description                                               | Default     |
|----------------|-----------------------------------------------------------|-------------|
| `-v`           | Log every query                                           | Off         |
| `-p [port]`    | Port to listen on                                         | `53`        |
| `-b [address]` | IPv4 address to bind to. Use `0.0.0.0` for all interfaces | `127.0.0.1` |
| `-l [file]`    | Hosts-style file of local records (`address name...`)     | None        |
| `-c [file]`    | File the popular query counts are saved to                | `popular_counts.txt` |
| `-q [file]`    | SQLite database every query is saved to                   | None        |
| `-d [file]`    | Blocklist file, one domain per line. Repeat for several   | `blocklist.txt` |
| `-a [subnet]`  | Subnet allowed to make queries, like `192.168.1.0/24`. Repeat for several | Private ranges and loopback |
| `-f [file]`    | Config file                                               | None        |
| `-h`           | Show usage and exit                                       |             |

Every option can also be set in a config file of `key: value` lines (see `raphdns.example.conf`), with flags taking precedence.

### Server info

The server answers `TXT` queries in the `CH` (CHAOS) class with information about itself:

```sh
dig @127.0.0.1 CH TXT stats.server
```

| Name             | Returns                                                                        |
|------------------|--------------------------------------------------------------------------------|
| `version.server` | The server version                                              |
| `id.server`      | The machine's hostname                                                         |
| `stats.server`   | Uptime, query counts and percentages for each outcome, and average response times since the server started |
| `all.stats.server` | The same stats over the whole query log (needs `-q`)                           |

## Performance

Measured on an Apple M4 Pro with the client and server on the same machine, over loopback, with query logging off:

| Measurement                               | Result                              |
|-------------------------------------------|-------------------------------------|
| Cached lookup (p50, one client)           | ~25 µs                              |
| Cached throughput (10 clients, 30 s runs) | ~100,000 queries/sec on one thread  |
| Uncached lookup                           | ~85–260 ms, depending on the domain |

These are best-case figures: nearly all queries are cache hits for 20 domains, with no network between client and server.

In real use on a Raspberry Pi on a home network( >65 hours and >115,000 queries):
- **45.0%** of queries were prefetched (popular domains)
- **14.8%** were answered from the regular cache.
- **30.3%** needed resolving
- **9.1%** were blocked.
- **0.8%** were from local + other

## Roadmap

### Caching
- [ ] Serve stale answers when upstream servers can't be reached (RFC 8767)
- [ ] Prime the root NS records into the cache at startup, so `dig +trace` works (RFC 8109)
- [ ] Save the cache to a file on exit and reload it at startup, to avoid cold starts
- [ ] Coalesce requests, so clients asking the same uncached question share one resolution instead of each starting their own
- [ ] Add predictive prefetching, refreshing names before they are expected to be queried

### Security
- [ ] Randomise the source port of each upstream query, adding up to 16 bits of entropy against Kaminsky-style cache poisoning
- [ ] Perform 0x20 case randomisation on upstream queries
- [ ] Implement DNSSEC validation

### Protocol
- [ ] Implement TCP fallback
- [ ] Implement IPv6 support
- [ ] Implement QNAME minimisation, sending each server only as much of the name as it needs (RFC 9156)
- [ ] PTR records for private IPs shouldn't go upstream and answer with NXDOMAIN if no such name exists (RFC 6303)
- [ ] Include an SOA record in blocked NXDOMAIN responses, so clients can cache them instead of asking again (RFC 2308)

### Logging and storage
- [ ] Store all persistent data (e.g. the popular query counts) in the SQLite database instead of separate files
  - [ ] Make the database mandatory
- [ ] Investigate why the `queries.db-shm` and `queries.db-wal` files persist, and whether the database is always closed cleanly
- [ ] Consider updating the stats from `log_query` instead of separately in `network.c`

### CLI
- [ ] Add a command to the CLI to analyse the saved queries (filter, dump to CSV etc.)
- [ ] Add a CLI command to resolve a single domain (like `dig`)

## Credits

The included blocklist is [HaGeZi's Multi PRO](https://github.com/hagezi/dns-blocklists).
