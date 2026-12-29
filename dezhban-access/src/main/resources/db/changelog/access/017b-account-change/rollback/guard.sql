DECLARE
    retained NUMBER;
BEGIN
    SELECT COUNT(*) INTO retained FROM DEZHBAN.ADMIN_ACCOUNT_CHANGE WHERE ROWNUM = 1;
    IF retained > 0 THEN
        RAISE_APPLICATION_ERROR(-20171, 'Retained account change evidence prevents rollback');
    END IF;
END;
