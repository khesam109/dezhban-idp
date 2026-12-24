-- Owner maintenance. Repeat in bounded commits. Preserve the one-use reservation past password freshness.
DELETE FROM DEZHBAN.DEVICE_BOUND_CHALLENGE
WHERE EXPIRES_AT < SYSTIMESTAMP - INTERVAL '1' DAY AND ROWNUM <= 5000;
COMMIT;
