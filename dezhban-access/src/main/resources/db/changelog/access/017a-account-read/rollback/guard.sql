DECLARE
    retained NUMBER;
BEGIN
    SELECT COUNT(*) INTO retained FROM DEZHBAN.ADMIN_ACCOUNT_READ WHERE ROWNUM = 1;
    IF retained > 0 THEN
        RAISE_APPLICATION_ERROR(-20170, 'Retained account read evidence prevents rollback');
    END IF;
END;
