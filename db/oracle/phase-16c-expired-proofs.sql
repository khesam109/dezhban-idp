-- Owner maintenance session. Repeat until the backlog is clear.
DELETE FROM DEZHBAN.OAUTH_DPOP_REPLAY WHERE EXPIRES_AT <= SYSTIMESTAMP AND ROWNUM <= 5000;
COMMIT;
