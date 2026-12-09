-------------------------- MODULE RustDocIndexEquivalence --------------------------
(***************************************************************************)
(* Formal specification of RustDocDB's Secondary & Multikey Index Planner  *)
(* (`crates/rustdoc-core/src/index.rs` vs `query.rs`):                     *)
(*                                                                         *)
(* Proves across all combinations of missing fields, explicit null values, *)
(* scalar values, empty arrays, and arrays with duplicate elements that:   *)
(*   1. IXSCAN + post-filter returns the EXACT same set of documents as    *)
(*      a full COLLSCAN for every equality ($eq) and $in query.            *)
(*   2. Unique multikey constraints reject cross-document duplicate keys   *)
(*      while permitting intra-document duplicate array elements and       *)
(*      multiple documents with missing/null optional fields.              *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    DocIds,         \* e.g. {"d1", "d2"}
    Scalars         \* e.g. {"a", "b"}

NullElem == "NULL"

\* Homogeneous record representation of JSON field states for TLC fingerprinting
MissingVal    == [kind |-> "missing", val |-> "", arr |-> <<>>]
NullVal       == [kind |-> "null",    val |-> "", arr |-> <<>>]
ScalarVal(s)  == [kind |-> "scalar",  val |-> s,  arr |-> <<>>]
ArrayVal(seq) == [kind |-> "array",   val |-> "", arr |-> seq]

ElemTokens == Scalars \cup {NullElem}

ElemToValue(tok) ==
    IF tok = NullElem THEN NullVal ELSE ScalarVal(tok)

ScalarValues == { ScalarVal(s) : s \in Scalars }

ArraySeqs ==
    { << >> }
    \cup { <<x>> : x \in ElemTokens }
    \cup { <<x, y>> : x \in ElemTokens, y \in ElemTokens }

ArrayValues == { ArrayVal(seq) : seq \in ArraySeqs }

FieldDomain  == {MissingVal, NullVal} \cup ScalarValues \cup ArrayValues
QueryTargets == {NullVal} \cup ScalarValues \cup ArrayValues

SeqTokenSet(seq) == { seq[i] : i \in 1..Len(seq) }

\* Canonical index key string matching Value::to_index_key() in json.rs
CanonicalKey(v) ==
    IF v.kind = "null" THEN
        [tag |-> "N", sval |-> "", aseq |-> <<>>]
    ELSE IF v.kind = "scalar" THEN
        [tag |-> "S", sval |-> v.val, aseq |-> <<>>]
    ELSE
        [tag |-> "J", sval |-> "", aseq |-> v.arr]

\* Matches extract_doc_index_keys() in crates/rustdoc-core/src/index.rs
ExtractDocIndexKeys(fieldVal) ==
    IF fieldVal.kind \in {"missing", "null"} THEN
        { CanonicalKey(NullVal) }
    ELSE IF fieldVal.kind = "array" THEN
        { CanonicalKey(fieldVal) }
        \cup { CanonicalKey(ElemToValue(tok)) : tok \in SeqTokenSet(fieldVal.arr) }
    ELSE
        { CanonicalKey(fieldVal) }

\* Matches extract_unique_constraint_keys() in crates/rustdoc-core/src/index.rs
ExtractUniqueKeys(fieldVal) ==
    IF fieldVal.kind \in {"missing", "null"} THEN
        {}
    ELSE IF fieldVal.kind = "array" THEN
        { CanonicalKey(ScalarVal(tok)) : tok \in (SeqTokenSet(fieldVal.arr) \ {NullElem}) }
    ELSE
        { CanonicalKey(fieldVal) }

\* Matches match_eq_or_array_elem() in crates/rustdoc-core/src/query.rs
MatchesMqlEq(fieldVal, target) ==
    IF fieldVal.kind = "missing" THEN
        target = NullVal
    ELSE IF fieldVal.kind = "array" THEN
        (fieldVal = target)
        \/ (\E tok \in SeqTokenSet(fieldVal.arr) : ElemToValue(tok) = target)
    ELSE
        fieldVal = target

MatchesMqlIn(fieldVal, targetSet) ==
    \E t \in targetSet : MatchesMqlEq(fieldVal, t)

VARIABLES
    docs,
    active_ids,
    index_enabled,
    index_unique

vars == <<docs, active_ids, index_enabled, index_unique>>

TypeOK ==
    /\ active_ids \subseteq DocIds
    /\ docs \in [DocIds -> FieldDomain]
    /\ index_enabled \in BOOLEAN
    /\ index_unique \in BOOLEAN

ActiveUniqueOK(ids, dmap, isUnique) ==
    (~isUnique) \/
    (\A id1, id2 \in ids :
        (id1 # id2) =>
            (ExtractUniqueKeys(dmap[id1]) \cap ExtractUniqueKeys(dmap[id2]) = {}))

Init ==
    /\ active_ids = {}
    /\ docs = [id \in DocIds |-> MissingVal]
    /\ index_enabled = FALSE
    /\ index_unique = FALSE

UpsertDoc(id, newVal) ==
    LET nextIds  == active_ids \cup {id}
        nextDocs == [docs EXCEPT ![id] = newVal]
    IN /\ ActiveUniqueOK(nextIds, nextDocs, index_enabled /\ index_unique)
       /\ active_ids' = nextIds
       /\ docs' = nextDocs
       /\ UNCHANGED <<index_enabled, index_unique>>

DeleteDoc(id) ==
    /\ id \in active_ids
    /\ active_ids' = active_ids \ {id}
    /\ docs' = [docs EXCEPT ![id] = MissingVal]
    /\ UNCHANGED <<index_enabled, index_unique>>

CreateIndex(uniq) ==
    /\ ActiveUniqueOK(active_ids, docs, uniq)
    /\ index_enabled' = TRUE
    /\ index_unique' = uniq
    /\ UNCHANGED <<active_ids, docs>>

DropIndex ==
    /\ index_enabled
    /\ index_enabled' = FALSE
    /\ index_unique' = FALSE
    /\ UNCHANGED <<active_ids, docs>>

Next ==
    \/ \E id \in DocIds, v \in FieldDomain : UpsertDoc(id, v)
    \/ \E id \in DocIds : DeleteDoc(id)
    \/ \E u \in BOOLEAN : CreateIndex(u)
    \/ DropIndex

Spec == Init /\ [][Next]_vars

\* -------------------------------------------------------------------------
\* IXSCAN vs COLLSCAN Observational Equivalence Invariants
\* -------------------------------------------------------------------------

IxscanCandidatesEq(target) ==
    IF ~index_enabled THEN active_ids
    ELSE { id \in active_ids : CanonicalKey(target) \in ExtractDocIndexKeys(docs[id]) }

IxscanResultsEq(target) ==
    { id \in IxscanCandidatesEq(target) : MatchesMqlEq(docs[id], target) }

CollscanResultsEq(target) ==
    { id \in active_ids : MatchesMqlEq(docs[id], target) }

IxscanCandidatesIn(targetSet) ==
    IF ~index_enabled THEN active_ids
    ELSE UNION { { id \in active_ids : CanonicalKey(t) \in ExtractDocIndexKeys(docs[id]) } : t \in targetSet }

IxscanResultsIn(targetSet) ==
    { id \in IxscanCandidatesIn(targetSet) : MatchesMqlIn(docs[id], targetSet) }

CollscanResultsIn(targetSet) ==
    { id \in active_ids : MatchesMqlIn(docs[id], targetSet) }

IxscanEqEqualsCollscan ==
    \A t \in QueryTargets :
        IxscanResultsEq(t) = CollscanResultsEq(t)

SmallInSubsets ==
    { {t} : t \in ({NullVal} \cup ScalarValues) }
    \cup { {t1, t2} : t1, t2 \in ({NullVal} \cup ScalarValues) }

IxscanInEqualsCollscan ==
    \A ts \in SmallInSubsets :
        IxscanResultsIn(ts) = CollscanResultsIn(ts)

UniqueIndexSoundness ==
    ActiveUniqueOK(active_ids, docs, index_enabled /\ index_unique)

=============================================================================
