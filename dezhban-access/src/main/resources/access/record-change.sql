INSERT INTO DEZHBAN.ADMIN_ACCOUNT_CHANGE
    (ID, COMMAND_ID, ACTOR_SUBJECT, ACTOR_AUTHENTICATED_AT, CLIENT_REGISTRATION_ID,
     CLIENT_ID, CLIENT_VERSION, GRANT_ID, ACCESS_JTI, TARGET_SUBJECT, ACTION_CODE, REASON_CODE,
     EXPECTED_VERSION, OUTCOME, RESULT_VERSION, RESULT_NOT_BEFORE)
VALUES (:id, :command, :actor, :authenticated, :registration, :client, :revision,
        :grant, :jti, :target, :action, :reason, :expected, :outcome, :version, :cutoff)
