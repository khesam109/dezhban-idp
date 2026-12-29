CREATE OR REPLACE PROCEDURE DEZHBAN.CHANGE_MOBILE_ROLE (
    p_actor IN VARCHAR2, p_target IN VARCHAR2, p_version IN NUMBER, p_role IN VARCHAR2,
    p_action IN VARCHAR2, p_expected_assignment IN NUMBER,
    p_outcome OUT VARCHAR2, p_assignment OUT NUMBER, p_approved_version OUT NUMBER, p_mode OUT VARCHAR2
) AUTHID DEFINER AS
    v_user NUMBER(19);
    v_role NUMBER(9);
    v_status VARCHAR2(20);
    v_version NUMBER(19);
    v_mode VARCHAR2(16);
    v_actor VARCHAR2(36);
BEGIN
    -- The caller owns the transaction, evidence cutoff and audit. No arbitrary
    -- DML or commit authority is exposed through this entry point.
    p_outcome := 'DENIED';
    SELECT ID INTO v_user FROM DEZHBAN.END_USER
    WHERE SUBJECT COLLATE BINARY = p_target AND USER_TYPE = 'MOBILE_USER'
      AND ENABLED = 1 AND VERSION = p_version
    FOR UPDATE;

    -- The offline publisher locks the parent before editing or withdrawing policy.
    SELECT ID, STATUS, VERSION INTO v_role, v_status, v_version FROM DEZHBAN.ACCESS_ROLE
    WHERE ROLE_CODE COLLATE BINARY = p_role AND USER_TYPE = 'MOBILE_USER'
    FOR UPDATE;
    SELECT MODE_CODE INTO v_mode FROM DEZHBAN.ADMIN_ROLE_POLICY
    WHERE ROLE_ID = v_role AND APPROVED_ROLE_VERSION = v_version FOR UPDATE;

    -- Compare verified people, not account UUIDs. No personal data leaves Oracle.
    SELECT u.SUBJECT INTO v_actor FROM DEZHBAN.END_USER u
    JOIN DEZHBAN.USER_PROFILE a ON a.USER_ID = u.ID
    JOIN DEZHBAN.USER_PROFILE t ON t.USER_ID = v_user
    WHERE u.SUBJECT COLLATE BINARY = p_actor AND u.USER_TYPE = 'SOKAN_USER' AND u.ENABLED = 1
      AND a.IDENTITY_VERIFIED_AT <= SYSTIMESTAMP AND t.IDENTITY_VERIFIED_AT <= SYSTIMESTAMP
      AND a.NATIONAL_ID <> t.NATIONAL_ID
      AND EXISTS (
          SELECT 1 FROM DEZHBAN.USER_ROLE_ASSIGNMENT x
          JOIN DEZHBAN.ACCESS_ROLE r ON r.ID = x.ROLE_ID
          JOIN DEZHBAN.ROLE_PERMISSION rp ON rp.ROLE_ID = r.ID
          JOIN DEZHBAN.ACCESS_PERMISSION ap ON ap.PERMISSION_CODE = rp.PERMISSION_CODE
          WHERE x.USER_ID = u.ID AND x.REVOKED_AT IS NULL AND x.CREATED_AT <= SYSTIMESTAMP
            AND r.STATUS = 'ACTIVE' AND ap.STATUS = 'ACTIVE'
            AND ap.PERMISSION_CODE = 'MOBILE_ROLE_MANAGE'
      );

    IF p_action = 'GRANT' AND p_expected_assignment IS NULL AND v_status = 'ACTIVE' AND v_mode = 'MANAGE' THEN
        INSERT INTO DEZHBAN.USER_ROLE_ASSIGNMENT (ID, CREATED_AT, CREATED_BY, USER_ID, USER_TYPE, ROLE_ID)
        SELECT DEZHBAN.USER_ROLE_ASSIGNMENT_SEQ.NEXTVAL, SYSTIMESTAMP, v_actor, v_user, 'MOBILE_USER', v_role
        FROM DUAL WHERE NOT EXISTS (
            SELECT 1 FROM DEZHBAN.USER_ROLE_ASSIGNMENT
            WHERE USER_ID = v_user AND ROLE_ID = v_role AND REVOKED_AT IS NULL
        );
        IF SQL%ROWCOUNT = 0 THEN
            p_outcome := 'CONFLICT';
            RETURN;
        END IF;
        p_assignment := DEZHBAN.USER_ROLE_ASSIGNMENT_SEQ.CURRVAL;
    ELSIF p_action = 'REVOKE' AND p_expected_assignment IS NOT NULL THEN
        -- A stale revoke must never close a replacement assignment.
        UPDATE DEZHBAN.USER_ROLE_ASSIGNMENT SET REVOKED_AT = SYSTIMESTAMP, REVOKED_BY = v_actor
        WHERE ID = p_expected_assignment AND USER_ID = v_user AND ROLE_ID = v_role
          AND REVOKED_AT IS NULL AND CREATED_AT <= SYSTIMESTAMP;
        IF SQL%ROWCOUNT = 0 THEN
            p_outcome := 'CONFLICT';
            RETURN;
        END IF;
        p_assignment := p_expected_assignment;
    ELSE
        RETURN;
    END IF;
    p_approved_version := v_version;
    p_mode := v_mode;
    p_outcome := 'APPLIED';
EXCEPTION
    WHEN NO_DATA_FOUND THEN
        p_outcome := 'DENIED';
END;
