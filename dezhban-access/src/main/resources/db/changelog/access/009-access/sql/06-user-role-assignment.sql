CREATE TABLE DEZHBAN.USER_ROLE_ASSIGNMENT (
    ID                NUMBER(19,0)                 NOT NULL,
    CREATED_AT        TIMESTAMP(6) WITH TIME ZONE  NOT NULL,
    CREATED_BY        VARCHAR2(128 CHAR)           NOT NULL,
    USER_ID           NUMBER(19,0)                 NOT NULL,
    USER_TYPE         VARCHAR2(30 CHAR)            NOT NULL,
    ROLE_ID           NUMBER(9,0)                  NOT NULL,
    REVOKED_AT        TIMESTAMP(6) WITH TIME ZONE,
    REVOKED_BY        VARCHAR2(128 CHAR)
);
