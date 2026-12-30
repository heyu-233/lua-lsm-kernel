# Lua-LSM Task 2 validation

## Task exit and applet accounting — 2026-12-30

- RV64, one vCPU, Generic KASAN, lockdep and PROVE_RCU_LIST: with the
  same test initramfs, kernel `1232318e00` reported an unprotected SRCU
  walk at security/lua/lsm.c:741. The guest tests succeeded but the host
  runner correctly failed. With the fix the full suite passed, including
  10 teardown/reload rounds, with no kernel diagnostics.
- Normal RV64 kernels passed the full suite on one and two vCPUs with
  20 teardown/reload rounds each. The standard two-vCPU KASAN/lockdep
  build also passed 10 rounds. Each round now checks that a child sees
  EPERM when opening the protected file before exiting.
- The additional two-vCPU PROVE_RCU_LIST run is **not a pass**. The
  applet warning disappeared and all 10 rounds completed, but the runner
  rejected boot warnings in kernel/locking/lockdep.c and kernel/kprobes.c
  present both before and after the fix.

## v7.4 applet migration — 2026-12-29

Base: openanolis/lua-lsm-kernel `023dca2687`. The old comparison image
was built from `0b2b08cc09` on v7.2. Both use the upstream RV64 support.
No Task 1 changes are included in this series.

- Built normal and Generic KASAN/lockdep RV64 kernels and static selftests
  with -Werror for the tests. The debug build warned about the existing
  2080-byte frame in lib/lua/lstrlib.c, outside this change.
- Normal 1 and 2 vCPU boots passed 20 actual teardown/reload rounds each;
  the 2 vCPU debug boot passed 10. All three passed 51 PoC checks,
  11 boundary/permission cases, 5 shared-FD cases and the stress workload.
  No unexpected kernel warnings, KASAN reports or lockdep diagnostics.
- The first test run found that getfenv is no longer available. The policy
  now checks the sandbox and normal current-task binding, plus updates
  while dispatch is disabled and enforcement after re-enabling. It checks
  pointer input rejection, not the old internal pointer export fixture.
  The C permission test checks the actual errno after dropping credentials
  instead of treating any failure of a shell utility as a denial.
- The separate task-local fail-nth sweep passed cold VM/bridge setup (1146
  injected points), string set (15), get (15), enumeration (4) and open
  (5), with same-task recovery. No new kmemleak or hardware run.

Three paired normal-kernel RV64 QEMU runs (old/new, new/old, old/new;
2 vCPUs, 1 GiB) produced 930 valid rows from 7,500,000 scalar and 420,000
management requests. Use analyze_bench.py with logs grouped old/new for
each pair. Across 31 scenarios the median of the paired throughput
changes per scenario ranged from -10.5% to +10.9%, with a median of -6.4%.
Two-thread split-applet incr changed by -10.5%, +2.5% and -11.1%. No
scenario regressed by over 10% in all three pairs. The underlying Linux
and Lua-LSM revisions changed, as did the listing path used in benchmark
setup. This is a migration comparison, not evidence of a speedup or an
isolated measurement of bridge overhead.

## Historical integration validation — 2026-10-16

Submission scope: Task 2 only. The historical RV64 runs below used the
combined integration branch, not the standalone Task 2 branch on unmodified
upstream. Task 1 RISC-V support is separate (PR #33); RV64 KASAN runs also
used the stack-unpoison follow-up in integration commit `aef506b09`. Neither
architecture change is part of this submission. See README prerequisites.

Earlier sections record historical implementations. The 2026-10-27
consistent snapshot was an experiment and is no longer the interface
contract. See the ABI document for current enumeration behavior. None of the
historical performance numbers measures the current revision.

Behavioral source revision: `fbd486345` (and the preceding two local commits).
This record and analyzer-help changes do not alter the measured kernel code.
All testing was in disposable RV64 QEMU guests, not on the host kernel.

## Correctness and safety

| Check | Result |
| --- | --- |
| Shared-dictionary PoC checks | 47/47 |
| Boundary, capability and first-creation cases | 8/8 |
| Shared open-file description cases | 5/5 |
| Original parallel update workload | 100 updates, passed |
| Normal kernel lifecycle | 20 full remove/re-register rounds at 1 CPU and at 2 CPUs |
| KASAN + lockdep kernel lifecycle | 10 rounds at 2 CPUs, full suite passed |
| Separate kmemleak profile | empty before/after reports, 10 rounds plus boundary/shared-FD checks |
| Task-scoped allocation fault sweeps | five targets passed with same-task/FD recovery |
| Tracefs diagnostic | 715 balanced request entry/exit intervals; peak overlap 4 |

Fault sweeps consumed 1068 points for cold VM/bridge setup, 15 for string set,
15 for string get, 3 for fresh enumeration and 5 for open. The sweep ends
only after reaching an unconsumed point, with a 4096-point safety bound.
The originally proposed 1024 bound was below the observed cold-VM allocation
count and was increased; reaching a bound was never accepted as success.

Initial failing runs were retained. Task 2 findings included
allocation/GC under task_call_func raw locks and loss of ENOMEM when
rethrowing a protected string conversion error.
These were fixed and the final profiles rerun. Same-key deletion now checks
tree membership under the dictionary lock to prevent double removal.

The lifecycle workload synchronizes withdrawal-phase participation before
calling unregister. Workers remain active across teardown, but the counters
do not assert every worker crossed a particular kernel instruction during
that syscall. EBUSY is not success: the fixture must disappear before reuse.

## Controlled performance comparison

GCC 13.3 / QEMU 8.2.2 / RV64 TCG multi-thread / 2 vCPU / 1 GiB. A and B use
the same normal config, fixed kernel release/build timestamp, initramfs and
benchmark binaries. A is the safe final code with only management bridge
and enumeration protection changed back to modules_mutex; B uses SRCU.
This is not a comparison against the removed typed C API.

Boot order: A1, B1, B2, A2, A3, B3. Scalar tests: 25 scenarios x 5 repeats x
10000 requests per boot, 7,500,000 measured requests across all six boots.
Separate enum/mixed tests add 420,000 measured operations. All 930 CSV rows
reported zero errors and passed response/counter checks; warmups are extra.
Tracing was disabled. No samples or slow repetitions were removed.

Each percentage below is the median of three paired throughput changes;
each pair compares medians of its five repetitions.

| Scenario | Paired throughput change |
| --- | ---: |
| Scalar set/get/incr, 1 thread | -1.51% to -4.06% across the five workloads |
| Scalar workloads, 2/4 threads | +52.15% to +64.56% across the 20 scenarios |
| Enumeration, 1 thread | -0.81% |
| Enumeration, 2 threads | +68.36% |
| Enumeration, 4 threads | +65.83% |
| Mixed, 1 thread | +4.04% |
| Mixed, 2 threads | +63.86% |
| Mixed, 4 threads | +60.35% |

No scenario regressed more than 10% in all three pairs. One single-thread
mixed pair declined 13.98%; it is retained, not discarded. Tail latencies
and pair-to-pair variation must be inspected in the raw report. Results
support improved multi-thread throughput for these emulated workloads,
not a blanket speedup: scalar single-thread throughput is slightly lower.
They do not establish real-hardware performance or isolated Lua bridge cost.

Analyze complete logs using:

```sh
python3 analyze_bench.py /absolute/output A1.log B1.log A2.log B2.log A3.log B3.log
```

The analyzer rejects missing completion markers, wrong sample counts,
duplicate records and nonzero errors, preserves raw CSV, and fails the
agreed repeated-regression threshold. See README for build/run commands,
config fragments and the protocol/ownership/permission contract.

## Limits

This is a tested development interface, not a stable production ABI.
At this baseline enumeration was not globally atomic. Shared FD write/read is not an automatic
transaction, and errors do not imply rollback. Allocation-fault and
kmemleak profiles are separate; the empty leak report is not proof for every
fault/interleaving combination. No KCSAN, exhaustive instruction-level
schedule exploration, real-board validation or fine-grained authorization
claim is made. No upstream acceptance or PR merge is implied.

## Consistent enumeration — 2026-10-27

Behavioral source: `b93381247a4177e2f7c6031546a89580aa29123b`.
Normal, KASAN/lockdep and separate kmemleak images were rebuilt from that
committed source. This section supersedes the baseline enumeration limit,
not its remaining shared-FD, authorization, rollback or hardware limits.

Named dictionary changes from both management and Lua hooks, dictionary
publication, and module LIVE/GOING transitions participate in a generation
plus overlapping-writer protocol. Readers capture node/string references
and scalar values, validate the global window, then format immutable copies.
Only compact tagged values are retained, not entire node/lock structures.
SRCU still protects module/dictionary lifetime during capture and formatting.
After eight conflicting attempts read returns EAGAIN without output; partial
reads of an accepted per-open snapshot are unaffected by later mutations.

| Check | Result |
| --- | --- |
| Normal RV64, 1 CPU | full suite, 20 complete unregister/re-register rounds |
| Normal RV64, 2 CPUs | full suite, 20 rounds |
| Generic KASAN + lockdep, 2 CPUs | full suite, 10 rounds; no unexpected diagnostics |
| New snapshot regression | 3/3 in all profiles; partial-read retention, cross-module counters, Lua-hook counters across dictionaries |
| Allocation failures | all 5 targets recovered; consumed points 1066/15/15/4/5 |
| Separate kmemleak | empty before/after reports; includes new snapshot test and 10 lifecycle rounds |
| Build/style | static selftests with -Werror, three kernel configs, git checks passed |

The new regression workload also ran against the old `e59a991df` image.
It detected impossible first/second counter pairs in both the management
and Lua-hook paths (for example 14/15 and 16/17). The final image passed the
same test. Debug testing actually returned EAGAIN, checked that the user
buffer was untouched, and recovered after updates stopped. Fault testing
now seeds a second named dictionary so later capture-allocation failure
also exercises cleanup after earlier values have acquired references.
These are workload tests, not exhaustive instruction-interleaving proofs.

### Enumeration integration performance regression

This is a NEW comparison: A = `e59a991df` with weak enumeration and SRCU;
B = `b93381247` with consistent snapshots and SRCU. It does not compare
mutex against SRCU, nor C APIs against Lua. Normal config bytes, toolchain,
test binaries, rootfs, QEMU parameters and tracing-off settings matched.
Kernel release/build metadata differs across commits, so this is an
integration regression check, not an isolated instruction-cost experiment.

Three pairs ran in A1-B1, B2-A2, A3-B3 order with five repetitions per
scenario: 930 raw rows, 7,500,000 scalar requests and 420,000 separate
enumeration/mixed operations, all without errors. Medians of the three
paired throughput changes are:

| Workload | Change |
| --- | ---: |
| Scalar scenarios, across 1/2/4 threads | -4.99% to +0.68% |
| Enumeration, 1 / 2 / 4 threads | +2.63% / -0.88% / -1.35% |
| Mixed, 1 / 2 / 4 threads | +3.71% / -3.40% / -4.31% |

No scenario declined over 10% in all three pairs. Caller backoff/retries
were included in latency; raw records and tail latencies were preserved.
Do not infer universal speedups or real-hardware performance from the small
positive changes. The purpose is a stronger snapshot contract with measured
cost, not a claim that consistency is free. Earlier experimental builds
kept formatting inside the validation window or used oversized records;
their slower results were retained separately, not mixed into final data.

Logs/images/configs and performance raw.csv/summary.json are retained in the
local `verify-enum.QsqB32` validation directory. Reproduce via the README's
private initramfs workflow and the existing host runner. The permission and
shared-FD transaction contracts have not changed.

## PR #37 review follow-up — 2026-11-26

The original commit (`a970bec40`) reports 0 errors, 35 warnings and 11
checks with `scripts/checkpatch.pl --strict -g a970bec40`. The earlier
zero-warning report covered a narrower patch and was not a result for the
whole submitted commit.

For the updated PR, check the complete diff, not just the follow-up commits:

```sh
git diff --no-ext-diff --no-renames upstream/lua-lsm...HEAD |
    scripts/checkpatch.pl --strict --no-tree -
```

Against upstream `680bd9572`, this produced 0 errors, 21 warnings and 4
checks. Remaining diagnostics include repeated words in mount arguments and
request fixtures, split test strings, naming and alignment hints, and the
generic `MAINTAINERS` reminder. No maintainer assignment is made here.

The review revision was built on the updated upstream RV64 support, without
the older integration-only architecture patches. Static selftests built
with `-Werror`. The two-vCPU QEMU full suite passed in the normal kernel
(20 complete unregister/re-register rounds) and in the KASAN/lockdep kernel
(10 rounds). Both runs passed the signed increment limits and the exact
65536-byte/oversized enumeration tests. The stress test checked a seeded
enumeration row instead of treating an empty result as success.
The separate fault-injection run passed all five cases: cold VM/bridge,
string set, string get, enumeration and open.

## PR #37 best-effort enumeration follow-up — 2026-12-02

The read view can mix rows from different times; it does not retry when
writers modify dictionaries. SRCU, tree/node locking and references still
protect the values, and partial reads of a prepared result remain stable.
Cross-module point-in-time snapshot tests are no longer applicable. The
boundary suite checks that a partial read retains its original bytes across
deletion and dictionary creation, and that a fresh open sees those changes.

Built normal and KASAN/lockdep RV64 configurations and static selftests
with `-Werror` on the actual Task 2 branch. The two-vCPU full QEMU runs
passed 47 PoC checks, 11 boundary cases, five shared-FD cases, and the
concurrent stress test. Normal and debug builds completed 20 and 10
unregister/re-register rounds respectively. The five debug allocation-fault
cases also passed and recovered. These runs did not repeat the historical
kmemleak or A/B performance experiments.
