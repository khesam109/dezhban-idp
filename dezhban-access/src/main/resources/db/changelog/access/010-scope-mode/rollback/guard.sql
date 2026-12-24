DECLARE
    blockers NUMBER;
BEGIN
    SELECT COUNT(*) INTO blockers FROM (
        SELECT 1 FROM DEZHBAN.OAUTH_SCOPE WHERE ACCESS_MODE = 'MACHINE' AND ROWNUM = 1
        UNION ALL
        SELECT 1 FROM USER_CONSTRAINTS WHERE R_OWNER = 'DEZHBAN'
            AND R_CONSTRAINT_NAME = 'OAUTH_SCOPE_CODE_MODE_UK'
            AND CONSTRAINT_NAME <> 'SCOPE_REQUIRED_MODE_FK'
    );
    IF blockers > 0 THEN
        RAISE_APPLICATION_ERROR(-20100, 'Preserve machine scopes and remove dependent client structures first.');
    END IF;
END;
