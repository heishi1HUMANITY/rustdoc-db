------------------------------ MODULE RustDocStorage ------------------------------
(***************************************************************************)
(* Formal specification of RustDocDB's multi-process CGI storage engine:   *)
(* - POSIX flock(LOCK_SH / LOCK_EX) concurrency & kernel crash-release     *)
(* - In-memory unique constraint check (_id and unique secondary index)    *)
(* - Staging .tmp write -> fsync -> atomic POSIX rename commit protocol    *)
(* - Crash hygiene: arbitrary worker crashes leaving partial .tmp files    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,        \* e.g. {"w1", "w2"}
    DocIds,         \* e.g. {"id1", "id2"}
    UniqueVals,     \* e.g. {"u1", "u2", "null"}
    MaxTx           \* finite bound for exhaustive model checking, e.g. 3

NoWorker == "none"
NullKey  == "null"

Docs == [id: DocIds, ukey: UniqueVals]

\* All well-formed subsets of Docs with unique primary _id
ValidPrimaryDocSets ==
    { S \in SUBSET Docs :
        \A d1, d2 \in S : (d1.id = d2.id) => (d1 = d2) }

SatisfiesUniqueIndex(S, idxOn) ==
    (~idxOn) \/
    (\A d1, d2 \in S :
        (d1.ukey # NullKey /\ d1.ukey = d2.ukey) => (d1 = d2))

VARIABLES
    lock_sh,              \* Subset of Workers holding LOCK_SH
    lock_ex,              \* Worker holding LOCK_EX, or NoWorker
    disk_committed,       \* Committed collection state (<col>.ndjson)
    disk_tmp,             \* "absent" | "partial_corrupt" | "fsynced_valid"
    unique_idx_enabled,   \* TRUE iff secondary unique index on ukey is active
    pc,                   \* Worker program counter
    worker_staged,        \* Candidate next document set per writer
    reader_obs,           \* Last observed snapshot per reader
    committed_history,    \* Set of all committed snapshots ever persisted
    disk_seq,             \* Monotonic committed version counter
    acked_ver             \* Highest version acknowledged to a caller

vars == <<
    lock_sh, lock_ex, disk_committed, disk_tmp, unique_idx_enabled,
    pc, worker_staged, reader_obs, committed_history, disk_seq, acked_ver
>>

TypeOK ==
    /\ lock_sh \subseteq Workers
    /\ lock_ex \in (Workers \cup {NoWorker})
    /\ disk_committed \in SUBSET Docs
    /\ disk_tmp \in {"absent", "partial_corrupt", "fsynced_valid"}
    /\ unique_idx_enabled \in BOOLEAN
    /\ pc \in [Workers -> {"idle", "sh_locked", "done_read",
                           "ex_locked", "ex_tmp_partial", "ex_tmp_fsynced", "ex_committed"}]
    /\ worker_staged \in [Workers -> SUBSET Docs]
    /\ reader_obs \in [Workers -> SUBSET Docs]
    /\ committed_history \subseteq (SUBSET Docs)
    /\ disk_seq \in 0..MaxTx
    /\ acked_ver \in 0..MaxTx

Init ==
    /\ lock_sh = {}
    /\ lock_ex = NoWorker
    /\ disk_committed = {}
    /\ disk_tmp = "absent"
    /\ unique_idx_enabled = FALSE
    /\ pc = [w \in Workers |-> "idle"]
    /\ worker_staged = [w \in Workers |-> {}]
    /\ reader_obs = [w \in Workers |-> {}]
    /\ committed_history = {{}}
    /\ disk_seq = 0
    /\ acked_ver = 0

\* -------------------------------------------------------------------------
\* Reader lifecycle (flock LOCK_SH)
\* -------------------------------------------------------------------------

BeginRead(w) ==
    /\ pc[w] = "idle"
    /\ lock_ex = NoWorker
    /\ lock_sh' = lock_sh \cup {w}
    /\ pc' = [pc EXCEPT ![w] = "sh_locked"]
    /\ UNCHANGED <<lock_ex, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq, acked_ver>>

\* Reader reads <col>.ndjson directly; orphan .tmp files are ignored by load_docs
ExecuteRead(w) ==
    /\ pc[w] = "sh_locked"
    /\ w \in lock_sh
    /\ reader_obs' = [reader_obs EXCEPT ![w] = disk_committed]
    /\ pc' = [pc EXCEPT ![w] = "done_read"]
    /\ UNCHANGED <<lock_sh, lock_ex, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, committed_history, disk_seq, acked_ver>>

EndRead(w) ==
    /\ pc[w] = "done_read"
    /\ lock_sh' = lock_sh \ {w}
    /\ pc' = [pc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lock_ex, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq, acked_ver>>

\* -------------------------------------------------------------------------
\* Writer / DDL lifecycle (flock LOCK_EX + tmp + fsync + atomic rename)
\* -------------------------------------------------------------------------

BeginWrite(w) ==
    /\ pc[w] = "idle"
    /\ disk_seq < MaxTx
    /\ lock_ex = NoWorker
    /\ lock_sh = {}
    /\ lock_ex' = w
    /\ pc' = [pc EXCEPT ![w] = "ex_locked"]
    /\ UNCHANGED <<lock_sh, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq, acked_ver>>

\* Valid candidate: passes primary _id + secondary unique check, cleans orphan .tmp, writes partial .tmp
StageAndWriteTmp(w, candidateDocs) ==
    /\ pc[w] = "ex_locked"
    /\ lock_ex = w
    /\ candidateDocs \in ValidPrimaryDocSets
    /\ SatisfiesUniqueIndex(candidateDocs, unique_idx_enabled)
    /\ worker_staged' = [worker_staged EXCEPT ![w] = candidateDocs]
    /\ disk_tmp' = "partial_corrupt"
    /\ pc' = [pc EXCEPT ![w] = "ex_tmp_partial"]
    /\ UNCHANGED <<lock_sh, lock_ex, disk_committed, unique_idx_enabled,
                   reader_obs, committed_history, disk_seq, acked_ver>>

\* Duplicate key violation (E11000): rejected in memory BEFORE touching disk_tmp or disk_committed
RejectDuplicateWrite(w, invalidDocs) ==
    /\ pc[w] = "ex_locked"
    /\ lock_ex = w
    /\ ~(invalidDocs \in ValidPrimaryDocSets /\ SatisfiesUniqueIndex(invalidDocs, unique_idx_enabled))
    /\ lock_ex' = NoWorker
    /\ pc' = [pc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lock_sh, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq, acked_ver>>

FsyncTmp(w) ==
    /\ pc[w] = "ex_tmp_partial"
    /\ lock_ex = w
    /\ disk_tmp = "partial_corrupt"
    /\ disk_tmp' = "fsynced_valid"
    /\ pc' = [pc EXCEPT ![w] = "ex_tmp_fsynced"]
    /\ UNCHANGED <<lock_sh, lock_ex, disk_committed, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq, acked_ver>>

AtomicRenameCommit(w) ==
    /\ pc[w] = "ex_tmp_fsynced"
    /\ lock_ex = w
    /\ disk_tmp = "fsynced_valid"
    /\ disk_committed' = worker_staged[w]
    /\ disk_tmp' = "absent"
    /\ committed_history' = committed_history \cup {worker_staged[w]}
    /\ disk_seq' = disk_seq + 1
    /\ pc' = [pc EXCEPT ![w] = "ex_committed"]
    /\ UNCHANGED <<lock_sh, lock_ex, unique_idx_enabled, worker_staged, reader_obs, acked_ver>>

AckAndReleaseWrite(w) ==
    /\ pc[w] = "ex_committed"
    /\ lock_ex = w
    /\ acked_ver' = disk_seq
    /\ lock_ex' = NoWorker
    /\ pc' = [pc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lock_sh, disk_committed, disk_tmp, unique_idx_enabled,
                   worker_staged, reader_obs, committed_history, disk_seq>>

\* createIndex(unique=true) under LOCK_EX succeeds iff existing committed docs satisfy uniqueness
EnableUniqueIndex(w) ==
    /\ pc[w] = "ex_locked"
    /\ lock_ex = w
    /\ ~unique_idx_enabled
    /\ SatisfiesUniqueIndex(disk_committed, TRUE)
    /\ unique_idx_enabled' = TRUE
    /\ disk_seq' = disk_seq + 1
    /\ acked_ver' = disk_seq + 1
    /\ lock_ex' = NoWorker
    /\ pc' = [pc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lock_sh, disk_committed, disk_tmp, worker_staged, reader_obs, committed_history>>

\* -------------------------------------------------------------------------
\* Crash fault injection: OS kernel automatically releases flock on FD close
\* -------------------------------------------------------------------------

WorkerCrash(w) ==
    /\ pc[w] # "idle"
    /\ lock_sh' = lock_sh \ {w}
    /\ lock_ex' = IF lock_ex = w THEN NoWorker ELSE lock_ex
    /\ pc' = [pc EXCEPT ![w] = "idle"]
    /\ worker_staged' = [worker_staged EXCEPT ![w] = {}]
    \* Note: disk_tmp is deliberately left as-is (may remain "partial_corrupt"!)
    /\ UNCHANGED <<disk_committed, disk_tmp, unique_idx_enabled,
                   reader_obs, committed_history, disk_seq, acked_ver>>

TerminalStutter ==
    /\ disk_seq = MaxTx
    /\ \A w \in Workers : pc[w] = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers :
        \/ BeginRead(w)
        \/ ExecuteRead(w)
        \/ EndRead(w)
        \/ BeginWrite(w)
        \/ \E cand \in SUBSET Docs :
            \/ StageAndWriteTmp(w, cand)
            \/ RejectDuplicateWrite(w, cand)
        \/ FsyncTmp(w)
        \/ AtomicRenameCommit(w)
        \/ AckAndReleaseWrite(w)
        \/ EnableUniqueIndex(w)
        \/ WorkerCrash(w)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

\* -------------------------------------------------------------------------
\* Safety & Crash-Consistency Invariants
\* -------------------------------------------------------------------------

LockMutualExclusion ==
    (lock_ex # NoWorker) => (lock_sh = {})

NoTornReads ==
    \A w \in Workers :
        (pc[w] = "done_read") => (reader_obs[w] \in committed_history)

PrimaryIdUniqueInvariant ==
    disk_committed \in ValidPrimaryDocSets

SecondaryUniqueIndexInvariant ==
    SatisfiesUniqueIndex(disk_committed, unique_idx_enabled)

CommittedDurabilityInvariant ==
    acked_ver <= disk_seq

=============================================================================
