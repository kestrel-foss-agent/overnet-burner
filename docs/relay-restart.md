# Does a record survive a relay restart?

Use the Burner checkout and installed Perl dependencies you use for local
runs, including Rex on PATH, Net::Nostr::Client and the dependencies of
overnet-perl's reference relay. Put Burner next to the monorepo's
`relay-perl/` and `core-perl/` directories, or set
`OVERNET_BURNER_RELAY_BIN` to the absolute path of your trusted local
checkout's `relay-perl/bin/overnet-relay.pl`. No Docker or existing service
is needed. Run:

```sh
bin/overnet-burner run --scenario scenarios/relay-restart.yml \
  --runner rex-local-workers --runs-dir runs --run-id recovery
```

Use a new run ID each time. This closed scenario accepts no commands, external
targets or additional workload. The ordinary live runner provisions local
guests. During its observation phase it runs the required operations through
Burner's ordered workflow journal:

1. Start an owned loopback relay with a file store in a private temporary
   directory. Wait for readiness from this generation, not a reused health file.
2. A real client publishes a synthetic kind-7800 record and waits for its own
   acceptance. Close the writer; it will never reconnect or republish. A
   separate client must receive that exact record in a completed stored query.
3. Stop and reap the relay child. Restart the same launcher with the same
   endpoint and store path; wait for new readiness. A forced kill is not a
   successful graceful restart.
4. A fresh client queries that relay directly for the event ID. Freeze the
   match at the first EOSE (end of stored events) for that subscription. A
   live delivery after EOSE cannot prove recovery. Save the observations and
   stop the last relay. Failure and interruption also trigger cleanup; SIGKILL
   and machine loss cannot be handled by the running controller.

### Prove the test can fail

Copy the scenario and add **one** `control:` field. Run the same command with
the copied file and a new run ID. Both controls must return nonzero:

| Control | What really changes | Expected verdict |
|---|---|---|
| `empty-store` | Move only the run's closed synthetic store aside before generation two; the fresh relay opens an empty store at the same path. | `resilience_failed`: query completed, exact record missing. |
| `observer-unavailable` | Withhold the fresh observer's subscription and disconnect it; the restarted relay itself stays healthy. | `inconclusive_partial_run`: no completed observation. |

A normal pass is `resilience_passed`. A provider exception, such as a launcher
that cannot start, is `orchestration_failed`, not evidence of lost records.
A refused initial write or missing initial record remains an explicit failed
baseline in the journal; the recovery conclusion is inconclusive because
there was no known durable starting point. A completed post-restart query is
not undone by a later reader disconnect error. The writer, unlike the readers,
must disconnect successfully before any restart.
All non-passing outcomes return nonzero from **run**. The **report** command
rebuilds the result and reports whether report generation succeeded.

### What to keep

`report.json` is the top-level result. `workflow-plan.json` and
`workflow-report.json` record the planned stages, observed numeric evidence
and any steps never reached. `relay-build.json` records and compares the launcher fingerprints at both starts
(and checks again at readiness), identifying the observed launcher bytes (not a digest of its entire dependency tree), Perl and client version.
`relay-cleanup.json` is written after private fixture cleanup. Neither private
key, raw record, relay log, nor raw store is included in these artifacts.
For repeatable comparisons also pin the Burner and overnet-perl source
revisions and dependencies. In CI the real CLI test uses the reference
checkout; the test never substitutes a fake relay.

After downloading the CI artifact, point Burner at a case directory:

```sh
bin/overnet-burner report --run-dir ./none --relay-proof
```

At creation, before the relay starts, Burner records a fresh proof ID in
the original manifest. It also writes `relay-origin.json` as a minimal
export of that identity without the manifest’s host details. Report
regeneration checks observations against the original manifest; exported
replay uses `relay-origin.json`, not an ID derived from observations. An
absent or inconsistent origin cannot establish a passing result. This is
consistency checking against a trusted origin, not a signed attestation.

The read-only mode uses that origin and the five result files above. It
does not need the relay, full manifest, logs, or original filesystem. It prints the replayed verdict and exits zero only
for a proven pass agreeing with the completed run. Without this flag,
regenerating the full report still requires the original run directory.

This proves one synthetic immutable record across a **graceful process
restart**. It is not a crash/power-loss, multi-host, community-move or
application plug-in conformance claim. Existing load scenarios and the local
archive workflow keep their current behavior.
