DECLARE
    records NUMBER;
BEGIN
    SELECT COUNT(*) INTO records FROM DEZHBAN.OAUTH_INTROSPECTOR WHERE ROWNUM = 1;
    IF records > 0 THEN
        RAISE_APPLICATION_ERROR(-20131, 'Introspection credentials exist. Roll forward.');
    END IF;
END;
