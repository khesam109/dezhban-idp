-- Oracle still resolves the table and SELECT privilege in the empty branch.
-- Never scan token history or manufacture a transaction to test writes.
SELECT SYS_CONTEXT('USERENV', 'DATABASE_ROLE') AS DB_ROLE,
       SYS_CONTEXT('USERENV', 'SESSION_USER') AS DB_USER
FROM DUAL
UNION ALL
SELECT NULL, NULL FROM DEZHBAN.OAUTH_ACCESS_TOKEN WHERE 1 = 0
