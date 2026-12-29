-- Offline owner only. Hold this lock through policy publication or withdrawal.
SELECT ID, VERSION, STATUS FROM DEZHBAN.ACCESS_ROLE
WHERE ROLE_CODE COLLATE BINARY = :roleCode AND USER_TYPE = 'MOBILE_USER'
FOR UPDATE
