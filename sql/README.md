# SQL queries

Queries for analysing the database the server writes when started with `-q` (or `query-log: yes` in the config file).

Every query the server handles is saved as one row in the `queries` table, so these can answer questions the live logs can't, like how traffic splits over days or weeks.

## Running them

```sh
sqlite3 -readonly -box data/raphdns.db < sql/stats.sql
```

The database uses WAL mode, so a read-only query won't block the running server.

## Queries

| File          | Shows                                                                          |
|---------------|--------------------------------------------------------------------------------|
| `stats.sql`   | How queries were answered (prefetch, cache, resolved, blocked, local, other), as counts and percentages |
| `domains.sql` | Every requested domain with how many times it was asked for, most requested first |
| `clients.sql` | Queries per client, with their share of traffic, blocked count and % and number of distinct domains |
| `blocked.sql` | The most blocked domains, with how many clients asked for each and whether it was blocked through a CNAME |
| `hourly.sql`  | Queries for each hour of the day in local time, the average per day, and the blocked %       |

## The `queries` table

| Column        | Contents                                                       |
|---------------|----------------------------------------------------------------|
| `timestamp`   | Unix time in ms                                                |
| `client`      | IPv4 address of the client                                     |
| `domain`      | Name asked for, `NULL` if the packet had no usable question     |
| `type`        | Record type number (1 = A, 28 = AAAA etc.), `NULL` as above     |
| `outcome`     | What happened, as in the `-v` log: `Resolved`, `Answered`, `Blocked`, `Local`, `Chaos`, `Failed`… |
| `detail`      | Extra information, like `from prefetch`, or `NULL`              |
| `duration_ns` | Time from receiving the query to answering it                   |

CDN names like `*.akamaiedge.net` often rank highly in `domains.sql`. Devices cache a CNAME and its target separately, and CDN targets have short TTLs, so the target gets asked for directly much more often than the original name.
