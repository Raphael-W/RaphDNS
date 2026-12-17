-- Queries per client, busiest first, with how many of each client's queries were blocked
SELECT client,
       COUNT(*)                                                          AS queries,
       ROUND(100.0 * COUNT(*) / (SELECT COUNT(*) FROM queries), 1)       AS percent,
       SUM(outcome = 'Blocked')                                          AS blocked,
       ROUND(100.0 * SUM(outcome = 'Blocked') / COUNT(*), 1)             AS blocked_percent,
       COUNT(DISTINCT LOWER(domain))                                     AS domains
FROM queries
GROUP BY client
ORDER BY queries DESC;
