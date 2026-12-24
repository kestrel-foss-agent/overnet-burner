use strictures 2;
use Test2::V0;

use Cwd        qw(abs_path);
use File::Temp qw(tempdir);
use File::Copy qw(copy);
use FindBin;

use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);

my $root  = abs_path("$FindBin::Bin/..");
my $tmp   = tempdir(CLEANUP => 1);
my $runs  = $ENV{OVERNET_BURNER_RELAY_RESULTS} // "$tmp/runs";
my $relay = $ENV{OVERNET_BURNER_RELAY_BIN}     // "$root/../relay-perl/bin/overnet-relay.pl";
if (!-f $relay) {
    bail_out('required reference relay is missing') if $ENV{OVERNET_BURNER_REQUIRE_RELAY};
    plan skip_all => 'requires an overnet-perl checkout; see docs/relay-restart.md';
}
local $ENV{OVERNET_BURNER_RELAY_BIN} = $relay;

# Invoke the actual CLI entry point in-process so coverage instruments the
# controller too. The fixture still launches independent real relay processes.
require "$root/bin/overnet-burner";
my $source = read_file("$root/scenarios/relay-restart.yml");

# Creation alone records the origin. A second run with the same display ID
# still has a different identity, even before either run produces evidence.
my $init_case = "$root/scenarios/relay-restart.yml";
for my $case_dir (qw(first second)) {
    is(main('init-run', '--scenario', $init_case, '--runs-dir', "$tmp/$case_dir", '--run-id', 'none'),
        0, 'initialize without starting a relay');
}
my $first_origin   = read_json_file("$tmp/first/none/relay-origin.json");
my $first_manifest = read_json_file("$tmp/first/none/manifest.json");
my $second_origin  = read_json_file("$tmp/second/none/relay-origin.json");
is $first_origin, $first_manifest->{relay_proof}, 'the initialized manifest records the exported origin independently';
ok !-e "$tmp/first/none/workflow-report.json", 'no scenario observation exists at creation';
isnt $first_origin->{proof_id}, $second_origin->{proof_id}, 'identical human names do not share a proof identity';

for my $case (
    [none                   => 'passed',     'resilience_passed',        0],
    ['empty-store'          => 'failed',     'resilience_failed',        1],
    ['observer-unavailable' => 'incomplete', 'inconclusive_partial_run', 1],
) {
    my ($control, $verdict, $run_verdict, $exit) = @{$case};
    my $input = "$tmp/$control.yml";
    write_file($input, $source . "control: $control\n");
    is(main('run', '--scenario', $input, '--runs-dir', $runs, '--run-id', $control), $exit, "$control CLI status");
    my $dir    = "$runs/$control";
    my $report = read_json_file("$dir/workflow-report.json");
    is $report->{verdict}, $verdict, "$control workflow verdict";
    my $steps = $report->{steps};
    is [map { $_->{id} } @{$steps}],
        [qw(start health publish read-before restart-stop restart-start restart-health read-after release)],
        'required order';
    is [map { $_->{status} } @{$steps}[0 .. 6]], [('passed') x 7], 'real seed, baseline and restart observed';
    is $steps->[2]{evidence}, {accepted    => 1, writer_closed => 1}, 'acknowledgement and stopped writer';
    is $steps->[3]{evidence}, {exact_match => 1, eose          => 1}, 'known record was readable before restart';
    is $steps->[4]{evidence}{reaped},     1, 'original relay exited';
    is $steps->[6]{evidence}{generation}, 2, 'fresh replacement reached readiness';

    if ($control eq 'observer-unavailable') {
        is $steps->[7]{reason}, 'no_observation', 'absent observer is not a negative finding';
        ok !exists $steps->[7]{evidence}, 'no invented zero when no observation completed';
    } else {
        is $steps->[7]{evidence}, {exact_match => $exit ? 0 : 1, eose => 1}, 'completed post-restart query and match';
    }
    is read_json_file("$dir/relay-cleanup.json"),
        {proof_id => $report->{proof_id}, owned_processes => 0, private_fixture_removed => 1},
        'private resources cleaned even after a stopped workflow';
    like read_json_file("$dir/relay-build.json")->{launcher_sha256}, qr/\A[0-9a-f]{64}\z/mxs,
        'tested launcher identified';
    is read_json_file("$dir/report.json")->{run}{verdict}, $run_verdict, 'top-level verdict agrees';
    is(main('report', '--run-dir', $dir), 0, 'regenerate report from retained evidence');
    is read_json_file("$dir/report.json")->{run}{verdict}, $run_verdict, 'replay does not require a live fixture';
    my $bundle = tempdir(CLEANUP => 1);
    for my $file (
        qw(relay-origin.json report.json workflow-plan.json workflow-report.json relay-build.json relay-cleanup.json)) {
        copy("$dir/$file", "$bundle/$file") or die "copy proof artifact: $!";
    }
    is(main('report', '--run-dir', $bundle, '--relay-proof'),
        $exit, 'verify the allowlisted CI bundle with neither live services nor the original run directory');
    if ($control eq 'none') {
        for my $artifact (
            qw(relay-origin.json relay-build.json relay-cleanup.json workflow-plan.json workflow-report.json report.json)
        ) {
            my $source_ok = read_file("$bundle/$artifact");
            my $fresh     = read_json_file("$bundle/$artifact");
            if ($artifact eq 'report.json') {
                $fresh->{extensions}{relay_restart}{proof_id} = 'b' x 64;
            } else {
                $fresh->{proof_id} = 'b' x 64;
            }
            write_file("$bundle/$artifact", json_text($fresh));
            isnt(main('report', '--run-dir', $bundle, '--relay-proof'), 0, "reject mixed-run $artifact");
            write_file("$bundle/$artifact", $source_ok);
        }
        my $origin_path = "$bundle/relay-origin.json";
        rename $origin_path, "$tmp/retained-origin.json" or die "move disposable origin: $!";
        isnt(main('report', '--run-dir', $bundle, '--relay-proof'),
            0, 'export replay fails closed without its original origin');
        rename "$tmp/retained-origin.json", $origin_path or die "restore disposable origin: $!";

        my $manifest_path  = "$dir/manifest.json";
        my $saved_manifest = read_file($manifest_path);
        my $bad_manifest   = read_json_file($manifest_path);
        delete $bad_manifest->{relay_proof}{proof_id};
        write_file($manifest_path, json_text($bad_manifest));
        is(main('report', '--run-dir', $dir), 0, 'report can describe an incomplete proof');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'complete observations cannot replace the missing manifest identity';
        $bad_manifest->{relay_proof} = $second_origin;
        write_file($manifest_path, json_text($bad_manifest));
        is(main('report', '--run-dir', $dir), 0, 'report can describe a mismatched origin');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'independently recorded evidence must match the manifest';
        write_file($manifest_path, $saved_manifest);
        is(main('report', '--run-dir', $dir), 0, 'restore original manifest and result');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'resilience_passed',
            'matching origin restores the verified result';

        my $top_level = read_json_file("$bundle/report.json");
        $top_level->{run}{result_class} = 'orchestration';
        write_file("$bundle/report.json", json_text($top_level));
        isnt(main('report', '--run-dir', $bundle, '--relay-proof'),
            0, 'replayed classification must agree with top level');
        copy("$dir/report.json", "$bundle/report.json") or die "restore report: $!";
        my $journal = read_json_file("$bundle/workflow-report.json");
        $journal->{steps}[3]{reason} = 'not_reached';
        write_file("$bundle/workflow-report.json", json_text($journal));
        isnt(main('report', '--run-dir', $bundle, '--relay-proof'),
            0, 'reject contradictory observed status and reason');
        copy("$dir/workflow-report.json", "$bundle/workflow-report.json") or die "restore journal: $!";
        my @corrupt_artifacts = (
            ['workflow-plan.json',   sub { return []; },                                  'nonmapping plan'],
            ['workflow-report.json', sub { return []; },                                  'nonmapping journal'],
            ['relay-cleanup.json',   sub { return []; },                                  'nonmapping cleanup'],
            ['relay-build.json',     sub { return []; },                                  'nonmapping build'],
            ['relay-build.json', sub { $_[0]->{launchers}[1] = 'f' x 64; return $_[0]; }, 'different second launcher'],
            ['workflow-report.json', sub { $_[0]->{steps}[0] = []; return $_[0]; },       'nonmapping journal step'],
            [
                'workflow-report.json',
                sub { $_[0]->{steps}[0]{kind} = 'check'; return $_[0]; },
                'contradictory step kind'
            ],
            [
                'workflow-report.json',
                sub { $_[0]->{steps}[5]{evidence}{generation} = 1; return $_[0]; },
                'wrong generation on completed restart'
            ],
        );

        for my $case (@corrupt_artifacts) {
            my ($file, $corrupt, $label) = @{$case};
            my $original = read_file("$bundle/$file");
            write_file("$bundle/$file", json_text($corrupt->(read_json_file("$bundle/$file"))));
            isnt(main('report', '--run-dir', $bundle, '--relay-proof'), 0, "reject $label");
            write_file("$bundle/$file", $original);
        }
        my $original_plan = read_file("$bundle/workflow-plan.json");
        my $broken_plan   = read_json_file("$bundle/workflow-plan.json");
        $broken_plan->{steps} = [];
        write_file("$bundle/workflow-plan.json", json_text($broken_plan));
        isnt(main('report', '--run-dir', $bundle, '--relay-proof'),
            0, 'reject a passed journal paired with an empty required plan');
        write_file("$bundle/workflow-plan.json", $original_plan);
        my $good        = read_file("$dir/workflow-report.json");
        my $intact_plan = read_file("$dir/workflow-plan.json");
        write_file("$dir/workflow-plan.json", json_text([]));
        is(main('report', '--run-dir', $dir), 0, 'nonmapping plan is safely handled when regenerating the report');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'nonmapping plan is not a proof';
        write_file("$dir/workflow-plan.json", $intact_plan);

        my $invalid_identity = read_json_file("$dir/workflow-plan.json");
        $invalid_identity->{proof_id} = 'not-a-run-fingerprint';
        write_file("$dir/workflow-plan.json", json_text($invalid_identity));
        is(main('report', '--run-dir', $dir), 0, 'rebuilding after a malformed identity remains safe');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'malformed identity cannot prove a run';
        write_file("$dir/workflow-plan.json", $intact_plan);

        my $summary_conflict = read_json_file("$bundle/workflow-report.json");
        $summary_conflict->{verdict} = 'failed';
        write_file("$dir/workflow-report.json", json_text($summary_conflict));
        is(main('report', '--run-dir', $dir), 0, 'rebuild despite contradictory journal summary');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'a conflicting summary invalidates a pass';

        write_file("$dir/workflow-report.json",
            json_text({provider => 'relay-restart', verdict => 'passed', steps => []}));
        is(main('report', '--run-dir', $dir), 0, 'can regenerate with a damaged observation journal');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'bare passed cannot prove recovery';
        my $baseline = read_json_file("$bundle/workflow-report.json");
        $baseline->{verdict}                      = 'failed';
        $baseline->{steps}[2]{status}             = 'failed';
        $baseline->{steps}[2]{reason}             = 'condition_not_met';
        $baseline->{steps}[2]{evidence}{accepted} = 0;

        for my $unreached (@{$baseline->{steps}}[3 .. 8]) {
            delete $unreached->{evidence};
            @{$unreached}{qw(status reason)} = qw(not_run not_reached);
        }
        write_file("$dir/workflow-report.json", json_text($baseline));
        is(main('report', '--run-dir', $dir), 0, 'rebuild a rejected baseline');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'failed initial publish was observed but cannot prove lost recovery data';
        my $miss = read_json_file("$bundle/workflow-report.json");
        $miss->{steps}[7]{status}   = 'failed';
        $miss->{steps}[7]{reason}   = 'condition_not_met';
        $miss->{steps}[7]{evidence} = {exact_match => 0};

        for my $unreached (@{$miss->{steps}}[8 .. 8]) {
            delete $unreached->{evidence};
            @{$unreached}{qw(status reason)} = qw(not_run not_reached);
        }
        write_file("$dir/workflow-report.json", json_text($miss));
        is(main('report', '--run-dir', $dir), 0, 'rebuild an unsubstantiated failure');
        is read_json_file("$dir/report.json")->{run}{verdict}, 'inconclusive_partial_run',
            'missing EOSE is not data loss';
        write_file("$dir/workflow-report.json", $good);
        is(main('report', '--run-dir', $dir), 0, 'restore the original retained report');
    }
    unlike json_text($report), qr/synthetic\ relay\ recovery|ws:\/\/|BEGIN\ PRIVATE/mxs, 'public evidence is redacted';
}

my $input = "$tmp/bad.yml";
write_file($input, $source . "target: ws://example.invalid\n");
isnt(main('run', '--scenario', $input, '--runs-dir', $runs, '--run-id', 'external'), 0, 'reject unowned targets');
ok !-e "$runs/external", 'validation precedes setup';
for my $suffix ("control: null\n", "control: ~\n", "---\ncontrol: empty-store\n", "---\nnull\n") {
    write_file($input, $source . $suffix);
    isnt(main('run', '--scenario', $input, '--runs-dir', $runs, '--run-id', 'invalid-doc'),
        0, 'reject null control or trailing document');
    ok !-e "$runs/invalid-doc", 'document rejected before run setup';
}
write_file($input, $source . "control: typo\n");
isnt(main('run', '--scenario', $input, '--runs-dir', $runs, '--run-id', 'typo'), 0, 'reject unknown control');
isnt(
    main(
        'run', '--scenario', "$root/scenarios/relay-restart.yml",
        '--runs-dir', $runs, '--run-id', 'noop', '--runner', 'noop'
    ),
    0,
    'noop cannot prove a restart'
);

{
    local $ENV{OVERNET_BURNER_RELAY_BIN} = "$tmp/absent-relay";
    is(
        main('run', '--scenario', "$root/scenarios/relay-restart.yml", '--runs-dir', $runs, '--run-id', 'no-launcher'),
        1,
        'missing executable fails the run'
    );
    ok !-e "$runs/no-launcher/relay-build.json",  'a missing launcher produces no misleading build fingerprint';
    ok -f "$runs/no-launcher/relay-cleanup.json", 'cleanup evidence is still retained if no build ran';
    is read_json_file("$runs/no-launcher/report.json")->{run}{verdict}, 'orchestration_failed', 'not a product failure';
    is read_json_file("$runs/no-launcher/workflow-report.json")->{steps}[0]{reason}, 'provider_error',
        'lifecycle error retained';
}

done_testing;
