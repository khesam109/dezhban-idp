-- Maintenance account only. Bind an approved retention cutoff with time zone.
-- One bounded batch per transaction. The scheduler owns commit, rollback and pacing.
DELETE FROM DEZHBAN.HARDWARE_TOKEN_CHALLENGE
WHERE EXPIRES_AT < LEAST(:retention_cutoff, SYSTIMESTAMP)
  AND ROWNUM <= 1000;
