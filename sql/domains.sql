-- Every domain that has been requested, with how many times, most requested first
-- Names are compared ignoring case, as DNS does
SELECT LOWER(domain) AS domain,
       COUNT(*)      AS count
FROM queries
WHERE domain IS NOT NULL -- Queries with no usable question
GROUP BY LOWER(domain)
ORDER BY count DESC, domain;
