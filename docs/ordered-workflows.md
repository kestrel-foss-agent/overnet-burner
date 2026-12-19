# Ordered workflow scenarios

Use a workflow when the order and outcome of individual operations matter, not
their throughput. The bundled example writes a synthetic guide, makes a backup,
restores it, and compares the restored bytes against the original. It exercises
the harness, not an actual community move.

```sh
overnet-burner workflow --scenario scenarios/workflow-local-restore.yml --run-dir restore-run
```

Choose a **new** directory under an existing parent. The normalized input is
saved as `workflow-plan.json`. The machine result is `workflow-report.json`
(version 1). These artifacts are separate from load-test `report.json`; no
metric thresholds or smoke verdicts apply. The CLI exits zero only for
`verdict: passed`. A missing, unreadable, incomplete or failed report is not
evidence that a workflow passed. Keep the plan and report together.

A workflow declares a version, a registered local provider and a nonempty list
of steps. Each step has a unique ID and a provider operation name. **Every
step is required**, and at least one must be a check. YAML cannot register
code, select a command, choose paths or endpoints, or launch workers. The
workflow is separate from relay provisioning, load, chaos and adversary
scenarios.

Before executing anything Burner records every planned step as `not_run`.
It updates the report by atomic rename before and after each operation. A
started step without a recorded outcome remains `unconfirmed`, even if the
operation itself had a side effect. An observed false check or provider error
is `failed`; an unavailable observation is `not_run` with a reason. When an
observation lacks valid declared evidence, `missing_evidence_fields` lists the
field names without their values. A reported pass with missing evidence stays
incomplete. An observed failure stays failed with its original reason even
when evidence is incomplete. Following steps remain `not_run/not_reached`.
Neither an interruption nor a missing check can produce a passing verdict.
These are process-interruption semantics, not a power-loss durability
guarantee.

## Adding a provider

A maintainer implements and reviews a named provider in source and adds it
to the fixed registry in `Overnet::Burner::Workflow`. Its operation table maps
each literal name to an action or check, a callback, and the names of
nonnegative integer evidence fields it promises. The callback receives a
fresh, private temporary working directory shared only with the other steps
of that run. Return a hash with `pass => 1` only for observed success,
`pass => 0` for failure, or no value if the observation is unavailable. A
check should expose the minimum numeric evidence needed to interpret its
result. Missing declared evidence blocks success. Never register a general
command runner; never put tokens, payloads, account IDs or private history in
evidence. The sample provider reports byte counts and equality, not contents.

A real community-move provider would call the implementation's move and read
independent destination evidence. It must not simulate the move or treat
an absent observer as observing zero bytes. No such integration is provided
by this example.
