-- Queries for each hour of the day (local time), to show the network's daily rhythm
-- avg_per_day divides by the number of days each hour appears in the log, so hours missing
-- from a partial first or last day aren't averaged down
WITH hours AS (
    SELECT STRFTIME('%H:00', timestamp / 1000, 'unixepoch', 'localtime') AS hour,
           DATE(timestamp / 1000, 'unixepoch', 'localtime')              AS day,
           outcome
    FROM queries
)
SELECT hour,
       COUNT(*)                                              AS queries,
       COUNT(DISTINCT day)                                   AS days,
       ROUND(1.0 * COUNT(*) / COUNT(DISTINCT day), 1)        AS avg_per_day,
       ROUND(100.0 * SUM(outcome = 'Blocked') / COUNT(*), 1) AS blocked_percent
FROM hours
GROUP BY hour
ORDER BY hour;
