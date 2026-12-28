-- Optional one-time provisioning in a new, dedicated SQL*Plus session as the
-- catalog owner. Run after migration. No user assignment or client is created.
-- A name collision must stop the change, never attach rights to an existing role.
WHENEVER SQLERROR EXIT FAILURE ROLLBACK
DECLARE
    v_role_id NUMBER(9,0);
BEGIN
    INSERT INTO DEZHBAN.ACCESS_PERMISSION (CREATED_AT, PERMISSION_CODE, DESCRIPTION, STATUS)
    VALUES (SYSTIMESTAMP, 'MOBILE_ACCOUNT_READ', 'Look up one mobile account by subject', 'ACTIVE');

    INSERT INTO DEZHBAN.OAUTH_SCOPE (CREATED_AT, SCOPE_CODE, DESCRIPTION, STATUS, ACCESS_MODE)
    VALUES (SYSTIMESTAMP, 'dezhban.accounts.read', 'Read mobile account status and assigned roles', 'ACTIVE', 'DELEGATED');

    INSERT INTO DEZHBAN.SCOPE_REQUIRED_PERMISSION (SCOPE_CODE, PERMISSION_CODE)
    VALUES ('dezhban.accounts.read', 'MOBILE_ACCOUNT_READ');

    INSERT INTO DEZHBAN.ACCESS_ROLE (ID, CREATED_AT, ROLE_CODE, USER_TYPE, DESCRIPTION, STATUS)
    VALUES (DEZHBAN.ACCESS_ROLE_SEQ.NEXTVAL, SYSTIMESTAMP, 'SOKAN_SUPPORT_READER',
            'SOKAN_USER', 'Look up mobile account status and assigned roles', 'ACTIVE')
    RETURNING ID INTO v_role_id;

    INSERT INTO DEZHBAN.ROLE_PERMISSION (ROLE_ID, PERMISSION_CODE)
    VALUES (v_role_id, 'MOBILE_ACCOUNT_READ');
END;
/
COMMIT;
EXIT SUCCESS
