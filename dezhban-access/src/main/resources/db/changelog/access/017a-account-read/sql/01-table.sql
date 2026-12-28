CREATE TABLE DEZHBAN.ADMIN_ACCOUNT_READ (
    ID                      VARCHAR2(36 CHAR)            NOT NULL,
    CREATED_AT              TIMESTAMP(6) WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
    ACTOR_SUBJECT           VARCHAR2(36 CHAR)            NOT NULL,
    CLIENT_REGISTRATION_ID  VARCHAR2(36 CHAR)            NOT NULL,
    CLIENT_ID               VARCHAR2(100 CHAR)           NOT NULL,
    CLIENT_VERSION          NUMBER(19,0)                 NOT NULL,
    GRANT_ID                VARCHAR2(36 CHAR)            NOT NULL,
    ACCESS_JTI              VARCHAR2(36 CHAR)            NOT NULL,
    TARGET_SUBJECT          VARCHAR2(36 CHAR)            NOT NULL,
    OUTCOME                 VARCHAR2(16 CHAR)            NOT NULL
);
