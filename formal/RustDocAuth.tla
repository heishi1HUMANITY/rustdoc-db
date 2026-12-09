------------------------------- MODULE RustDocAuth -------------------------------
(***************************************************************************)
(* Formal specification of RustDocDB's RBAC & Lock Discipline              *)
(* (`crates/rustdoc-core/src/auth.rs`):                                    *)
(* - Bijection-checked against all 16 ActionKind variants in Rust          *)
(* - Key rotation immediately revokes retired Admin and Read-Only keys     *)
(* - Public read toggle (`allow_public_read`) grants anonymous READ only,  *)
(*   never downgrades non-empty invalid keys, and never grants WRITE/DDL   *)
(* - Every authorized action enforces its exact required POSIX lock mode   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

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

AllActions == ReadActions \cup WriteActions \cup DdlActions

AdminKeyPool == {"rk_admin_v1", "rk_admin_v2"}
RoKeyPool    == {"rk_ro_v1", "rk_ro_v2"}
EmptyKey     == ""
BadKey       == "rk_forged_invalid"

SuppliedKeyDomain == AdminKeyPool \cup RoKeyPool \cup {EmptyKey, BadKey}

RequiredLock(act) ==
    IF act = "ping" THEN "NONE"
    ELSE IF act \in ReadActions THEN "LOCK_SH"
    ELSE "LOCK_EX"

\* Pure authorization decision mirroring authenticate_action() in auth.rs
DecideAuth(adminKey, roKey, publicRead, suppliedKey, act) ==
    IF suppliedKey = adminKey THEN
        [allowed |-> TRUE, status |-> 200, role |-> "admin", lock |-> RequiredLock(act)]
    ELSE IF roKey # EmptyKey /\ suppliedKey = roKey THEN
        IF act \in ReadActions THEN
            [allowed |-> TRUE, status |-> 200, role |-> "readonly", lock |-> RequiredLock(act)]
        ELSE
            [allowed |-> FALSE, status |-> 403, role |-> "none", lock |-> "NONE"]
    ELSE IF suppliedKey = EmptyKey /\ publicRead /\ (act \in ReadActions) THEN
        [allowed |-> TRUE, status |-> 200, role |-> "readonly", lock |-> RequiredLock(act)]
    ELSE
        [allowed |-> FALSE, status |-> 401, role |-> "none", lock |-> "NONE"]

VARIABLES
    active_admin_key,
    active_ro_key,
    allow_public_read,
    revoked_keys,
    last_req,
    last_decision

vars == <<active_admin_key, active_ro_key, allow_public_read, revoked_keys, last_req, last_decision>>

TypeOK ==
    /\ active_admin_key \in AdminKeyPool
    /\ active_ro_key \in RoKeyPool
    /\ active_admin_key # active_ro_key
    /\ allow_public_read \in BOOLEAN
    /\ revoked_keys \subseteq (AdminKeyPool \cup RoKeyPool)
    /\ last_req \in [key: SuppliedKeyDomain, action: AllActions]
    /\ last_decision \in [
        allowed: BOOLEAN,
        status: {200, 401, 403},
        role: {"admin", "readonly", "none"},
        lock: {"NONE", "LOCK_SH", "LOCK_EX"}
       ]

Init ==
    /\ active_admin_key = "rk_admin_v1"
    /\ active_ro_key = "rk_ro_v1"
    /\ allow_public_read = FALSE
    /\ revoked_keys = {}
    /\ last_req = [key |-> EmptyKey, action |-> "ping"]
    /\ last_decision = DecideAuth("rk_admin_v1", "rk_ro_v1", FALSE, EmptyKey, "ping")

EvaluateRequest(suppliedKey, act) ==
    /\ last_req' = [key |-> suppliedKey, action |-> act]
    /\ last_decision' = DecideAuth(active_admin_key, active_ro_key, allow_public_read, suppliedKey, act)
    /\ UNCHANGED <<active_admin_key, active_ro_key, allow_public_read, revoked_keys>>

RotateAdminKey(newKey) ==
    /\ newKey \in AdminKeyPool
    /\ newKey # active_admin_key
    /\ newKey # active_ro_key
    /\ revoked_keys' = (revoked_keys \cup {active_admin_key}) \ {newKey}
    /\ active_admin_key' = newKey
    /\ last_decision' = DecideAuth(newKey, active_ro_key, allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<active_ro_key, allow_public_read, last_req>>

RotateReadOnlyKey(newKey) ==
    /\ newKey \in RoKeyPool
    /\ newKey # active_ro_key
    /\ newKey # active_admin_key
    /\ revoked_keys' = (revoked_keys \cup {active_ro_key}) \ {newKey}
    /\ active_ro_key' = newKey
    /\ last_decision' = DecideAuth(active_admin_key, newKey, allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<active_admin_key, allow_public_read, last_req>>

TogglePublicRead ==
    /\ allow_public_read' = ~allow_public_read
    /\ last_decision' = DecideAuth(active_admin_key, active_ro_key, ~allow_public_read, last_req.key, last_req.action)
    /\ UNCHANGED <<active_admin_key, active_ro_key, revoked_keys, last_req>>

Next ==
    \/ \E k \in SuppliedKeyDomain, a \in AllActions : EvaluateRequest(k, a)
    \/ \E k \in AdminKeyPool : RotateAdminKey(k)
    \/ \E k \in RoKeyPool : RotateReadOnlyKey(k)
    \/ TogglePublicRead

Spec == Init /\ [][Next]_vars

\* -------------------------------------------------------------------------
\* Security & Lock-Discipline Invariants
\* -------------------------------------------------------------------------

NoWriteOrDdlWithoutActiveAdminKey ==
    (last_decision.allowed /\ last_req.action \in (WriteActions \cup DdlActions))
        => (last_req.key = active_admin_key /\ last_decision.role = "admin")

RotatedKeysImmediatelyRevoked ==
    (last_req.key \in revoked_keys /\ last_req.key # active_admin_key /\ last_req.key # active_ro_key)
        => (~last_decision.allowed /\ last_decision.status = 401)

PrivateModeRejectsEmptyAndInvalidKeys ==
    (~allow_public_read /\ last_req.key \notin {active_admin_key, active_ro_key})
        => (~last_decision.allowed /\ last_decision.status = 401)

InvalidNonEmptyKeyNeverDowngradesToPublicRead ==
    (last_req.key # EmptyKey /\ last_req.key \notin {active_admin_key, active_ro_key})
        => (~last_decision.allowed /\ last_decision.status = 401)

ReadOnlyKeyGets403OnMutation ==
    (last_req.key = active_ro_key /\ last_req.action \in (WriteActions \cup DdlActions))
        => (~last_decision.allowed /\ last_decision.status = 403)

LockDisciplineInvariant ==
    last_decision.allowed =>
        /\ (last_req.action \in (WriteActions \cup DdlActions)) => (last_decision.lock = "LOCK_EX")
        /\ (last_req.action \in (ReadActions \ {"ping"}))       => (last_decision.lock = "LOCK_SH")
        /\ (last_req.action = "ping")                           => (last_decision.lock = "NONE")

=============================================================================
