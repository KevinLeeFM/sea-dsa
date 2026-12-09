# Checked ordinary value flow

`checked_value_flow.py INPUT ROOT OUTPUT.json` runs the pinned SeaTypist
producer on the original bytes. Pass `--producer`, `--core`,
`--formalization-root` and `--llvm-dis` explicitly. The adapter pins the
producer, checked Lean executable and LLVM 18 reader by SHA-256. Bitcode is
identified by its file magic. Original textual LLVM is verified and read with
the pinned LLVM 18 `opt` alongside `llvm-dis`. Both routes keep the exact
original input digest and check it against the producer's snapshot. It writes an
atomic JSON result even when the producer rejects the input or the adapter
cannot establish coverage. The admission status and the coverage status are
separate. The result records the original module digest, root, checked
execution identity, target and source-coordinate pairs.

The current bridge covers a closed leaf on the x86-64 target in the fixtures.
It checks the original, prepared and analyzed LLVM root listings for equality,
checks the source target and the MiniLL target representation, and checks every
ordinary memory instruction against the translated opcode, access type, width,
alignment and function-qualified local operand. It allows unrelated original
definitions and globals to be removed when the selected leaf has no references
to them. The `closed-root` fixture verifies this on a two-definition module with
unrelated mutable state. Calls, atomics, metadata, aggregate addressing and
unmodeled target layouts stay uncovered. Missing evidence produces no
exclusions. Incoming memory, initial contents, copies and any other uncovered
supplier remain possible.

Each exclusion identifies a particular original store and load through
zero-based LLVM block and instruction ordinals. It carries the checked access
pointer binding, access type and a concrete finite layout in the load pointer
bound. The layout supplies evidence against universal shallow access of the
store's type at bit offset zero. The adapter constructs witnesses only for
closed type forms it can interpret directly. It compares equal-width
non-byte-exempt whole-cell accesses and records different shallow types as the
independent LLVM comparator. A load's storage address may still alias the
store's address. Consumers must separately establish supplier coverage and
retain unknown targets.

## What the theorem provides

The exact checked rule is
`SeaTypist.Draft.Inference.Proof.inferCheckedModule_no_confused_value_flow`
in `SeaTypist/Proof/Inference/UniversalStoreLoad.lean`. It requires exact admitted
module inference and describes a successful ordinary load and a candidate
ordinary store propagated by a covered cell history. A supplying store must
agree in shallow access type at both endpoints.

The endpoint theorem already identifies that shallow type from each operation.
`Implementation/Emission/Rules.lean` emits
`pointer ≤ ptr(prod(value, top))` and constrains `value` to the ordinary
instruction's access type and width. `module_store_allAccessAt` and
`module_load_allAccessAt` in `Proof/Inference/AccessConsistency.lean`
derive universal agreement independently for each modeled access, before
considering its history. In the covered class, both endpoints of a
pointer-store and pointer-load pair consequently admit shallow pointer.
Different nested pointees provide no separating witness.

The activated source-base rule in `Proof/Inference/UniversalGepBounds.lean`
transports the same universal agreement to the justified displacement in the
base bound. It preserves the access kind. The `base-gep` diagnostic admits a
base with `ptr(prod(i64, ptr(i32)))` and a direct field operand with
`ptr(ptr(i32))`. The pointer field is at bit offset 64. Treating the enclosing
base as an offset-zero operand would incorrectly use the integer field. The
current adapter records the GEP case as uncovered.

An empty bound gives no counterexample to a universal predicate. Checked
qualified local pointer declarations require an admitted pointer layout.
`ModuleExecutableBounds.lean` checks qualified declarations and ordinary
reads across all listed blocks. The `dead-typed-conflict` diagnostic uses a
constant false branch with an incompatible store and gets the same qualified
declaration-or-read rejection as the reachable integer/pointer overwrite.
This is a producer outcome for these inputs. It does not establish that all
unreachable code is unadmitted.

## Replay

Run `verify_fixtures.py` with the same four tool flags plus `--llvm-as`
and `--scratch-parent`. It runs the pinned producer serially and emits a compact
receipt. The checked fixtures cover a cross-kind control in both directions,
two compatible suppliers, different nested pointer layouts, a full same-slot
overwrite, uncovered incoming pointers, byte-exempt reads, and unsupported
atomic, copy and GEP effects. Every exported exclusion in these controls also
follows from LLVM's explicit shallow access types. These controls establish no
additional AA gain. See `fixtures/checked-results.json` for exact input and
tool identities and `fixtures/base-gep-observation.json` for the field bounds.

## Measuring the full query roster

The query observer accepts `-query-shared-module-aa` to reuse one lazily built
SeaDSA graph after the module preparation pass. Each function still uses its
own LLVM AA manager and query context. The default without that flag remains
the per-function SeaDSA result. Six fixture modules and the exact cvc5
proof-checker translation unit had identical complete matrix bytes and
supplier reports in each of 70 arm comparisons between these modes. The
native control measured 12,127 alias queries per arm.

`paired-shared.py` selects that flag and runs the original stock, LLVM-only,
and checked arms under each of three AA pipelines, along with standalone
BasicAA. It verifies the same complete roster before comparing answers. For
an empty validated exclusion file it omits supplier reports and records that
scope. For nonempty files it retains aggregate supplier counts, the full
report digest, and each fact-bearing load receipt. A checked fact outside the
enumerated supplier set can add a diagnostic while leaving both the supplier
decision and alias answer unchanged.
