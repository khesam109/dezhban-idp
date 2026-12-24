-- Oracle DDL commits implicitly. Check both modules before revoking any grants.
DECLARE
    blockers NUMBER;
BEGIN
    SELECT COUNT(*) INTO blockers FROM (
        SELECT 1 FROM DEZHBAN.OAUTH_CLIENT WHERE ROWNUM = 1
        UNION ALL SELECT 1 FROM DEZHBAN.OAUTH_SCOPE WHERE ACCESS_MODE = 'MACHINE' AND ROWNUM = 1
        UNION ALL
        SELECT 1 FROM USER_CONSTRAINTS fk JOIN USER_CONSTRAINTS parent
            ON parent.CONSTRAINT_NAME = fk.R_CONSTRAINT_NAME
        WHERE fk.R_OWNER = 'DEZHBAN'
          AND (parent.TABLE_NAME IN ('OAUTH_CLIENT', 'OAUTH_CLIENT_REDIRECT_URI',
                                     'OAUTH_CLIENT_GRANT_TYPE', 'OAUTH_CLIENT_SCOPE')
               OR parent.CONSTRAINT_NAME = 'OAUTH_SCOPE_CODE_MODE_UK')
          AND fk.CONSTRAINT_NAME NOT IN ('CLIENT_SCOPE_CLIENT_FK', 'CLIENT_GRANT_CLIENT_FK',
              'CLIENT_REDIRECT_CLIENT_FK', 'CLIENT_SCOPE_CATALOG_FK', 'SCOPE_REQUIRED_MODE_FK')
    );
    IF blockers > 0 THEN
        RAISE_APPLICATION_ERROR(-20101, 'Preserve registrations, machine scopes and dependent authorizations.');
    END IF;
END;
