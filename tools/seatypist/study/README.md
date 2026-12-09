# Option 1 corpus runner

The runner uses a separate case-study workspace. Set `SEATYPIST_STUDY_ROOT` to that workspace if this checkout is outside its `option1/sea-dsa` directory. The study contains pinned source checkouts, inherited corpus records and the earlier inventory tools. The LLVM compiler directory and checked formalization directory can be specified using `SEATYPIST_LLVM_BIN` and `SEATYPIST_FORMALIZATION_ROOT`.

From the SeaDSA checkout:

```sh
sweep=tools/seatypist/study
option="$SEATYPIST_STUDY_ROOT/option1"
python3 -B "$sweep/sweep_census.py" "$option/snapshot-r1"
python3 -B "$sweep/sweep_inputs.py" "$option/snapshot-r1" ready "$option/ready-r1.json"
python3 -B "$sweep/sweep_run.py" "$option/snapshot-r1" "$option/run-r1" \
  --ready "$option/ready-r1.json" --ids-file "$option/case-ids.txt" \
  --slot 1 --reservation-mib 128
python3 -B "$sweep/sweep_audit.py" "$option/snapshot-r1" "$option/audit-r1" "$option/run-r1"
```

Each nonempty line in the case list is an input ID from the frozen census. The ready catalog supplies a path, byte length and full SHA-256 for materialized original inputs. The runner verifies the digest again and can also replay the archived protocol proof compiler command. Native protocol recipes provide members selected by the original native link. The runner verifies every member, the original order and the full linked LLVM input before starting a pair. Other native rebuilders can supply exact inputs through a ready catalog. A rebuild with different bytes requires a separate registration before measurement.

Use a slot assigned by the study coordinator and reserve the expected peak scratch for the current cases. The storage check includes durable project and disposable scratch use and the other active slot reservations. New files for one case go to a disposable directory under the study's scratch root. The runner atomically publishes only the compact result, all ordered producer receipts, submitted checked sidecar, complete query comparison and available source mapping. An existing case directory keeps its original tool and input identities. The selected adapter and paired driver are copied and hashed once per trial so branch edits cannot change a running case.

The query comparison requires the same full typed location inventory across stock, LLVM-only and checked-guided runs. The audit compares independently enumerated evaluator function names with the original ordered producer roster and reports historical attribution and remaining coverage separately. Historical producer rejections are only historical evidence. Fresh root outcomes distinguish checked admission, supported scope and execution gaps. The audit exits unsuccessfully while any registered input lacks its full paired result. The accompanying target ledger records additional build obligations without LLVM bytes.

`backfill_query_roots.py` can independently verify early saved query matrices that predate retained evaluator name hashes. It checks the input, original observer, query location roster and both name sets. Pass its output directory to `sweep_audit.py --roster-backfill` to incorporate those receipts. The original results remain immutable.

Use `verify_i1_replay.py` on an exact native multi-root case before enabling
`sweep_run.py --calibrated-i1`. The provider gets a fresh complete producer
rejection on the initial root, checks that the calibrated preparation reader
returns the same rejection, then verifies the retained i1 module flag on every
remaining root independently. A missing reader, failed control or inconclusive
root uses the original checked adapter. The saved provider controls and root
receipts identify exactly which route handled each root.

`backfill_sources.py` maps debug locations from exact retained Firedancer
modules onto the study's pinned lexical production definitions after checking
the complete LLVM function names and paired input digest. Pass the source
receipt directory to `sweep_audit.py --source-backfill`.
