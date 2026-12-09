------------------------------- MODULE RustDocAuth -------------------------------
(***************************************************************************)
(* Formal specification of RustDocDB's Pure-CGI Bootstrap, Session & RBAC  *)
(* (`crates/rustdoc-core/src/auth.rs`):                                    *)
(* - Bijection-checked against all 21 ActionKind variants in Rust          *)
(* - Uninitialized DB allows ONLY studioStatus and first-touch studioSetup *)
(* - Once initialized, studioSetup is permanently rejected (403)           *)
(* - Expiring/logged-out studio sessions and rotated API keys are          *)
(*   immediately revoked (401)                                             *)
(* - Public read toggle grants anonymous READ only, never downgrades       *)
(*   non-empty invalid credentials, and never grants WRITE/DDL/StudioAdmin *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

PublicMetaActions == {
    "studioStatus"
}

BootstrapActions == {
    "studioSetup"
}

StudioAuthActions == {
    "studioLogin"
}

StudioAdminActions == {
    "studioLogout",
    "studioUpdateSecurity"
}

ReadActions == {
    "ping",
    "listCollections",
    "find",
    "findOne",
    "count",
    "countDocuments",
    "aggregate"
}

WriteActions == {
    "insertOne",
    "insertMany",
    "updateOne",
    "updateMany",
    "deleteOne",
    "deleteMany"
}

DdlActions == {
    "createIndex",
    "dropIndex",
    "dropCollection"
}

AllActions ==
    PublicMetaActions
    \cup BootstrapActions
    \cup StudioAuthActions
    \cup StudioAdminActions
    \cup ReadActions
    \cup WriteActions
    \cup DdlActions

AdminKeyPool == {"rk_admin_v1", "rk_admin_v2"}
RoKeyPool    == {"rk_ro_v1", "rk_ro_v2"}
SessionPool  == {"rk_sess_s1", "rk_sess_s2"}
EmptyKey     == ""
BadKey       == "rk_forged_invalid"

SuppliedCredDomain == AdminKeyPool \cup RoKeyPool \cup SessionPool \cup {EmptyKey, BadKey}

RequiredLock(act) ==
    IF act = "ping" THEN "NONE"
    ELSE IF act \in (PublicMetaActions \cup ReadActions) THEN "LOCK_SH"
    ELSE "LOCK_EX"

\* Pure authorization decision mirroring authenticate_request_state() in auth.rs
DecideAuth(isInit, adminKey, roKey, sessToken, publicRead, suppliedCred, act) ==
    IF act \in PublicMetaActions THEN
        [allowed |-> TRUE, status |-> 200, role |-> "public_meta", lock |-> RequiredLock(act)]
    ELSE IF act \in BootstrapActions THEN
        IF ~isInit THEN
            [allowed |-> TRUE, status |-> 200, role |-> "admin", lock |-> RequiredLock(act)]
        ELSE
            [allowed |-> FALSE, status |-> 403, role |-> "none", lock |-> "NONE"]
    ELSE IF act \in StudioAuthActions THEN
        IF isInit THEN
            [allowed |-> TRUE, status |-> 200, role |-> "public_meta", lock |-> RequiredLock(act)]
        ELSE
            [allowed |-> FALSE, status |-> 401, role |-> "none", lock |-> "NONE"]
    ELSE IF ~isInit THEN
        [allowed |-> FALSE, status |-> 401, role |-> "none", lock |-> "NONE"]
    ELSE IF (suppliedCred # EmptyKey) /\ (suppliedCred = adminKey \/ (sessToken # EmptyKey /\ suppliedCred = sessToken)) THEN
        [allowed |-> TRUE, status |-> 200, role |-> "admin", lock |-> RequiredLock(act)]
    ELSE IF roKey # EmptyKey /\ suppliedCred = roKey THEN
        IF act \in ReadActions THEN
            [allowed |-> TRUE, status |-> 200, role |-> "readonly", lock |-> RequiredLock(act)]
        ELSE
            [allowed |-> FALSE, status |-> 403, role |-> "none", lock |-> "NONE"]
    ELSE IF suppliedCred = EmptyKey /\ publicRead /\ (act \in ReadActions) THEN
        [allowed |-> TRUE, status |-> 200, role |-> "readonly", lock |-> RequiredLock(act)]
    ELSE
        [allowed |-> FALSE, status |-> 401, role |-> "none", lock |-> "NONE"]

VARIABLES
    initialized,
    active_admin_key,
    active_ro_key,
    active_session,
    allow_public_read,
    revoked_creds,
    last_req,
    last_decision

vars == <<
    initialized, active_admin_key, active_ro_key, active_session,
    allow_public_read, revoked_creds, last_req, last_decision
>>

TypeOK ==
    /\ initialized \in BOOLEAN
    /\ active_admin_key \in (AdminKeyPool \cup {EmptyKey})
    /\ active_ro_key \in (RoKeyPool \cup {EmptyKey})
    /\ active_session \in (SessionPool \cup {EmptyKey})
    /\ (~initialized) => (active_admin_key = EmptyKey /\ active_ro_key = EmptyKey /\ active_session = EmptyKey)
    /\ initialized => (active_admin_key \in AdminKeyPool /\ active_ro_key \in RoKeyPool)
    /\ allow_public_read \in BOOLEAN
    /\ revoked_creds \subseteq (AdminKeyPool \cup RoKeyPool \cup SessionPool)
    /\ last_req \in [key: SuppliedCredDomain, action: AllActions]
    /\ last_decision \in [
        allowed: BOOLEAN,
        status: {200, 401, 403},
        role: {"public_meta", "admin", "readonly", "none"},
        lock: {"NONE", "LOCK_SH", "LOCK_EX"}
       ]

Init ==
    /\ initialized = FALSE
    /\ active_admin_key = EmptyKey
    /\ active_ro_key = EmptyKey
    /\ active_session = EmptyKey
    /\ allow_public_read = FALSE
    /\ revoked_creds = {}
    /\ last_req = [key |-> EmptyKey, action |-> "studioStatus"]
    /\ last_decision = DecideAuth(FALSE, EmptyKey, EmptyKey, EmptyKey, FALSE, EmptyKey, "studioStatus")

BootstrapSetup(adminK, roK, sessK) ==
    /\ ~initialized
    /\ adminK \in AdminKeyPool
    /\ roK \in RoKeyPool
    /\ sessK \in SessionPool
    /\ initialized' = TRUE
    /\ active_admin_key' = adminK
    /\ active_ro_key' = roK
    /\ active_session' = sessK
    /\ last_decision' = DecideAuth(TRUE, adminK, roK, sessK, allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<allow_public_read, revoked_creds, last_req>>

EvaluateRequest(suppliedCred, act) ==
    /\ last_req' = [key |-> suppliedCred, action |-> act]
    /\ last_decision' = DecideAuth(
        initialized, active_admin_key, active_ro_key, active_session,
        allow_public_read, suppliedCred, act)
    /\ UNCHANGED <<initialized, active_admin_key, active_ro_key, active_session, allow_public_read, revoked_creds>>

LoginMintSession(newSess) ==
    /\ initialized
    /\ newSess \in SessionPool
    /\ newSess # active_session
    /\ revoked_creds' =
        IF active_session = EmptyKey THEN revoked_creds \ {newSess}
        ELSE (revoked_creds \cup {active_session}) \ {newSess}
    /\ active_session' = newSess
    /\ last_decision' = DecideAuth(
        initialized, active_admin_key, active_ro_key, newSess,
        allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<initialized, active_admin_key, active_ro_key, allow_public_read, last_req>>

LogoutOrExpireSession ==
    /\ initialized
    /\ active_session # EmptyKey
    /\ revoked_creds' = revoked_creds \cup {active_session}
    /\ active_session' = EmptyKey
    /\ last_decision' = DecideAuth(
        initialized, active_admin_key, active_ro_key, EmptyKey,
        allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<initialized, active_admin_key, active_ro_key, allow_public_read, last_req>>

RotateAdminKey(newKey) ==
    /\ initialized
    /\ newKey \in AdminKeyPool
    /\ newKey # active_admin_key
    /\ revoked_creds' = (revoked_creds \cup {active_admin_key}) \ {newKey}
    /\ active_admin_key' = newKey
    /\ last_decision' = DecideAuth(
        initialized, newKey, active_ro_key, active_session,
        allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<initialized, active_ro_key, active_session, allow_public_read, last_req>>

RotateReadOnlyKey(newKey) ==
    /\ initialized
    /\ newKey \in RoKeyPool
    /\ newKey # active_ro_key
    /\ revoked_creds' = (revoked_creds \cup {active_ro_key}) \ {newKey}
    /\ active_ro_key' = newKey
    /\ last_decision' = DecideAuth(
        initialized, active_admin_key, newKey, active_session,
        allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<initialized, active_admin_key, active_session, allow_public_read, last_req>>

TogglePublicRead ==
    /\ initialized
    /\ allow_public_read' = ~allow_public_read
    /\ last_decision' = DecideAuth(
        initialized, active_admin_key, active_ro_key, active_session,
        ~allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<initialized, active_admin_key, active_ro_key, active_session, revoked_creds, last_req>>

Next ==
    \/ \E ak \in AdminKeyPool, rk \in RoKeyPool, sk \in SessionPool : BootstrapSetup(ak, rk, sk)
    \/ \E cred \in SuppliedCredDomain, a \in AllActions : EvaluateRequest(cred, a)
    \/ \E sk \in SessionPool : LoginMintSession(sk)
    \/ LogoutOrExpireSession
    \/ \E ak \in AdminKeyPool : RotateAdminKey(ak)
    \/ \E rk \in RoKeyPool : RotateReadOnlyKey(rk)
    \/ TogglePublicRead

Spec == Init /\ [][Next]_vars

\* -------------------------------------------------------------------------
\* Security, First-Touch Bootstrap & Lock-Discipline Invariants
\* -------------------------------------------------------------------------

UninitializedBlocksAllExceptStatusAndSetup ==
    (~initialized /\ last_req.action \notin (PublicMetaActions \cup BootstrapActions))
        => (~last_decision.allowed /\ last_decision.status = 401)

SetupNeverAllowedOnceInitialized ==
    (initialized /\ last_req.action \in BootstrapActions)
        => (~last_decision.allowed /\ last_decision.status = 403)

NoWriteDdlOrStudioAdminWithoutAdminCred ==
    (initialized /\ last_decision.allowed /\ last_req.action \in (WriteActions \cup DdlActions \cup StudioAdminActions))
        => /\ last_req.key \in ({active_admin_key, active_session} \ {EmptyKey})
           /\ last_decision.role = "admin"

RotatedOrLoggedOutCredsImmediatelyRevoked ==
    (last_req.key \in revoked_creds
     /\ last_req.key \notin {active_admin_key, active_ro_key, active_session}
     /\ last_req.action \notin (PublicMetaActions \cup BootstrapActions \cup StudioAuthActions))
        => (~last_decision.allowed /\ last_decision.status = 401)

PrivateModeRejectsAnonymousReads ==
    (initialized /\ ~allow_public_read /\ last_req.action \in ReadActions
     /\ last_req.key \notin ({active_admin_key, active_ro_key, active_session} \ {EmptyKey}))
        => (~last_decision.allowed /\ last_decision.status = 401)

InvalidNonEmptyCredNeverDowngradesToPublicRead ==
    (initialized /\ last_req.key # EmptyKey
     /\ last_req.key \notin ({active_admin_key, active_ro_key, active_session} \ {EmptyKey})
     /\ last_req.action \in (ReadActions \cup WriteActions \cup DdlActions \cup StudioAdminActions))
        => (~last_decision.allowed /\ last_decision.status = 401)

ReadOnlyKeyGets403OnMutationAndStudioAdmin ==
    (initialized /\ last_req.key = active_ro_key
     /\ last_req.action \in (WriteActions \cup DdlActions \cup StudioAdminActions))
        => (~last_decision.allowed /\ last_decision.status = 403)

LockDisciplineInvariant ==
    last_decision.allowed =>
        /\ (last_req.action \in (BootstrapActions \cup StudioAuthActions \cup StudioAdminActions \cup WriteActions \cup DdlActions))
            => (last_decision.lock = "LOCK_EX")
        /\ (last_req.action \in ((PublicMetaActions \cup ReadActions) \ {"ping"}))
            => (last_decision.lock = "LOCK_SH")
        /\ (last_req.action = "ping")
            => (last_decision.lock = "NONE")

=============================================================================
