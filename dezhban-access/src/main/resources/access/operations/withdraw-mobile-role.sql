-- Keep the role and existing assignments. Do not remove a replacement approval.
DELETE FROM DEZHBAN.ADMIN_ROLE_POLICY
WHERE ROLE_ID = :roleId AND APPROVED_ROLE_VERSION = :approvedVersion AND MODE_CODE = :policyMode
