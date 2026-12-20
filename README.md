# RaphDNS: a Fast DNS Resolver for Home Networks

Built to be one of the fastest home DNS resolvers. Most home traffic is the same names over and over, so RaphDNS learns what these are and can prepare them before your devices ask for them.

![Query log with verbose mode (-v), showing resolved, cached, blocked and rejected queries](docs/screenshot.png)

## Features

**Fast**
- Prefetches the names your home uses most, so they're answered from the cache
- Light enough for a Raspberry Pi, using only ~20MB of memory

**Private and secure**
- Resolves directly from the root servers, with no third-party resolver seeing all your queries
- Blocks ads, trackers and malware using [HaGeZi's Multi PRO](https://github.com/hagezi/dns-blocklists) blocklist of around 250,000 domains
- Only answers devices on your private network by default

**Made for home**
- Gives your devices local names like `nas.home.arpa` from a hosts-style file, including reverse lookups
- Reports live stats over DNS, including the cache hit rate and response times
- Logs every query with `-v`, colour-coded by outcome
- Saves every query to an SQLite database with `-q`

## Smart prefetching

Home traffic is repetitive: the same devices ask for the same names all day. RaphDNS learns which ones matter and keeps them cached, so the answer is usually ready before it's asked for. On a real home network running RaphDNS, **65%** of queries are answered from the cache (excluding local and blocked domains).

- **Popular domains:** the 300 most popular names are refreshed just before they expire
- **Refresh on use:** any name queried in the last 10% of its TTL is answered from the cache, then refreshed in the background
- **Next:** predicting which names will be needed before they are queried

## Performance

Measured on an Apple M4 Pro with the client and server on the same machine, over loopback, with query logging off:

| Measurement                               | Result                              |
|-------------------------------------------|-------------------------------------|
| Cached lookup (p50, one client)           | ~25 µs                              |
| Cached throughput (10 clients, 30 s runs) | ~100,000 queries/sec on one thread  |
| Uncached lookup                           | ~85–260 ms, depending on the domain |

These are best-case figures: nearly all queries are cache hits for 20 domains, with no network between client and server.

In real use on a Raspberry Pi on a home network (>65 hours and >115,000 queries):
- **45.0%** of queries were prefetched (popular domains)
- **14.8%** were answered from the regular cache.
- **30.3%** needed resolving
- **9.1%** were blocked.
- **0.8%** were from local + other

## Getting started

Requires CMake 3.20+ and a C17 compiler. Developed on macOS, and tested on macOS and Debian.

```sh
cmake -S . -B build
cmake --build build
sudo ./build/raphdns    # Port 53 requires root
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

## How it works

Written from scratch in C. Each query is checked against the blocklist, then local names, then the cache, and only then looked up from the root. Everything runs on a single thread using `poll()` and non-blocking sockets.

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
