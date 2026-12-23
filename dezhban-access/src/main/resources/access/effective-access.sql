-- One Oracle statement gives grants and requirements the same read-consistent snapshot.
-- Binary comparisons keep case-distinct scope names separate even on linguistic sessions.
WITH held AS (
    SELECT DISTINCT p.PERMISSION_CODE COLLATE BINARY AS PERMISSION_CODE
    FROM DEZHBAN.END_USER u
    JOIN DEZHBAN.USER_ROLE_ASSIGNMENT a ON a.USER_ID = u.ID AND a.USER_TYPE = u.USER_TYPE
    JOIN DEZHBAN.ACCESS_ROLE r ON r.ID = a.ROLE_ID AND r.USER_TYPE = a.USER_TYPE
    JOIN DEZHBAN.ROLE_PERMISSION rp ON rp.ROLE_ID = r.ID
    JOIN DEZHBAN.ACCESS_PERMISSION p ON p.PERMISSION_CODE = rp.PERMISSION_CODE
    WHERE u.ID = :userId AND u.SUBJECT COLLATE BINARY = :subject
      AND u.ENABLED = 1 AND (u.NOT_BEFORE IS NULL OR u.NOT_BEFORE <= :authenticatedAt)
      AND a.REVOKED_AT IS NULL AND a.CREATED_AT <= SYSTIMESTAMP
      AND r.STATUS = 'ACTIVE' AND p.STATUS = 'ACTIVE'
)
SELECT 'P' AS KIND, PERMISSION_CODE AS CODE FROM held
UNION ALL
SELECT 'S', s.SCOPE_CODE COLLATE BINARY
FROM DEZHBAN.OAUTH_SCOPE s
-- Inner join excludes scopes with zero requirements. Keep *all* requirements on the left,
-- including disabled permissions, so disabling one can never make a scope easier to obtain.
JOIN DEZHBAN.SCOPE_REQUIRED_PERMISSION req ON req.SCOPE_CODE = s.SCOPE_CODE COLLATE BINARY
LEFT JOIN held h ON h.PERMISSION_CODE = req.PERMISSION_CODE
WHERE s.STATUS = 'ACTIVE'
GROUP BY s.SCOPE_CODE COLLATE BINARY
HAVING COUNT(*) = COUNT(h.PERMISSION_CODE)
