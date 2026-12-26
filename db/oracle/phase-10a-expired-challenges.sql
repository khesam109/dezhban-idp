-- Owner maintenance. Repeat in bounded commits. Preserve the one-use reservation past password freshness.
-- Phase 12A retains transaction references. Clean up expired flows first.
DELETE FROM DEZHBAN.DEVICE_BOUND_CHALLENGE D
WHERE EXPIRES_AT < SYSTIMESTAMP - INTERVAL '1' DAY
  AND NOT EXISTS (SELECT 1 FROM DEZHBAN.NATIVE_OAUTH_FLOW F WHERE F.CHALLENGE_ID = D.ID)
  AND ROWNUM <= 5000;
COMMIT;
