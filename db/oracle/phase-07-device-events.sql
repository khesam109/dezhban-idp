-- Read committed events through a restricted audit reader. Deduplicate on ID in the
-- notification service. Overlap windows and reconcile late commits independently.
SELECT ID, CREATED_AT, USER_ID, AUTHENTICATOR_ID, REASON_CODE
FROM DEZHBAN.WEBAUTHN_REGISTRATION_EVENT
WHERE REASON_CODE IN ('CONFIRMED', 'REVOKED')
  AND CREATED_AT >= :window_start AND CREATED_AT < :window_end
ORDER BY CREATED_AT, ID;
