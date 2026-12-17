-- The most blocked domains, with how many clients asked for each
-- Useful for spotting what the blocklist catches, and anything it blocks by mistake
SELECT LOWER(domain)          AS domain,
       COUNT(*)               AS count,
       COUNT(DISTINCT client) AS clients,
       COALESCE(detail, '')   AS detail -- "CNAME" if it was blocked through a CNAME target
FROM queries
WHERE outcome = 'Blocked'
GROUP BY LOWER(domain), detail
ORDER BY count DESC, domain;
