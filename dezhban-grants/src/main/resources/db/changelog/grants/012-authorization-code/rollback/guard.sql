DECLARE
    records NUMBER;
BEGIN
    SELECT COUNT(*) INTO records FROM DEZHBAN.OAUTH_GRANT WHERE ROWNUM = 1;
    IF records > 0 THEN
        RAISE_APPLICATION_ERROR(-20112, 'Existing authorizations must be preserved. Disable issuance and roll forward.');
    END IF;
END;
