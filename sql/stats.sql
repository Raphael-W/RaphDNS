-- How each query was answered, as counts and percentages of all queries
-- Matches the outcomes the server logs: "Answered" queries are split by whether the answer was prefetched
WITH categorised AS (
    SELECT CASE
               WHEN outcome = 'Answered' AND detail = 'from prefetch' THEN 'prefetch'
               WHEN outcome = 'Answered' THEN 'cache'
               WHEN outcome = 'Resolved' THEN 'resolved'
               WHEN outcome = 'Blocked' THEN 'blocked'
               WHEN outcome = 'Local' THEN 'local'
               ELSE 'other' -- Failed, refused, rejected, malformed and duplicate queries
           END AS category
    FROM queries
)
SELECT category,
       COUNT(*) AS queries,
       ROUND(100.0 * COUNT(*) / (SELECT COUNT(*) FROM queries), 1) AS percent
FROM categorised
GROUP BY category
ORDER BY CASE category
             WHEN 'prefetch' THEN 1
             WHEN 'cache' THEN 2
             WHEN 'resolved' THEN 3
             WHEN 'blocked' THEN 4
             WHEN 'local' THEN 5
             ELSE 6
         END;
