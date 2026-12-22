-- Trusted operator binds the reviewed account ID, account type, role code and actor.
-- Expect exactly one insert. Both composite FKs must agree on the account type.
INSERT INTO DEZHBAN.USER_ROLE_ASSIGNMENT (ID, CREATED_AT, CREATED_BY, USER_ID, USER_TYPE, ROLE_ID)
SELECT DEZHBAN.USER_ROLE_ASSIGNMENT_SEQ.NEXTVAL, SYSTIMESTAMP, :actor, :userId, r.USER_TYPE, r.ID
FROM DEZHBAN.ACCESS_ROLE r
WHERE r.ROLE_CODE COLLATE BINARY = :roleCode AND r.USER_TYPE = :userType AND r.STATUS = 'ACTIVE'
