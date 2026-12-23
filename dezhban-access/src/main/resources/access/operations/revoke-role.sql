-- A retried command must never revoke a replacement grant. Expect exactly one update.
UPDATE DEZHBAN.USER_ROLE_ASSIGNMENT
SET REVOKED_AT = SYSTIMESTAMP, REVOKED_BY = :actor
WHERE ID = :assignmentId AND USER_ID = :userId AND REVOKED_AT IS NULL
