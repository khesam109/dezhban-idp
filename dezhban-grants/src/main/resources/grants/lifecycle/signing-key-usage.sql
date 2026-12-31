-- Preserve one clock sample even with no live JWTs. Include revoked rows and
-- all refresh generations. Keep the range predicate on the bare indexed column.
SELECT SYSTIMESTAMP AS DATABASE_TIME,
       SYS_CONTEXT('USERENV', 'DATABASE_ROLE') AS DATABASE_ROLE,
       SYS_CONTEXT('USERENV', 'SESSION_USER') AS SESSION_USER_NAME,
       usage_by_key.SIGNING_KEY_ID, usage_by_key.LAST_EXPIRY
FROM DUAL
LEFT JOIN (
    SELECT SIGNING_KEY_ID, MAX(EXPIRES_AT) AS LAST_EXPIRY
    FROM DEZHBAN.OAUTH_ACCESS_TOKEN
    WHERE EXPIRES_AT >= SYSTIMESTAMP - NUMTODSINTERVAL(?, 'SECOND')
    GROUP BY SIGNING_KEY_ID, RAWTOHEX(SIGNING_KEY_ID)
) usage_by_key ON 1 = 1
