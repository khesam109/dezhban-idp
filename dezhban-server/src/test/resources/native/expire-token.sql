-- Simulate a very short access lifetime within the independent five-minute password window.
UPDATE DEZHBAN.OAUTH_ACCESS_TOKEN SET EXPIRES_AT = SYSTIMESTAMP WHERE GRANT_ID = ?
