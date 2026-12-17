-- Queries for each hour of the day (local time), across every day in the log
-- avg_per_day divides by the number of days the log covers, so hours are comparable
WITH days AS (
    SELECT MAX(1, COUNT(DISTINCT DATE(timestamp / 1000, 'unixepoch', 'localtime'))) AS n FROM queries
)
SELECT STRFTIME('%H:00', timestamp / 1000, 'unixepoch', 'localtime')     AS hour,
       COUNT(*)                                                          AS queries,
       ROUND(1.0 * COUNT(*) / (SELECT n FROM days), 1)                   AS avg_per_day,
       ROUND(100.0 * SUM(outcome = 'Blocked') / COUNT(*), 1)             AS blocked_percent
FROM queries
GROUP BY hour
ORDER BY hour;
