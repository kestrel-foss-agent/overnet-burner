use strictures 2;

use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use JSON ();
use Test2::V0;

use lib "$FindBin::Bin/../lib";

use Overnet::Burner::Config;
use Overnet::Burner::Runner;
use Overnet::Burner::RunLedger;

my $repo          = "$FindBin::Bin/..";
my $bin           = "$repo/bin/overnet-burner";
my $scenario_path = "$repo/scenarios/single-relay-baseline.yml";
my $scenario      = Overnet::Burner::Config->load_file($scenario_path);
my @rex_tasks     = qw(bootstrap deploy start warmup run chaos collect cleanup);
my @bundle_files  = (
    'Rexfile',                       'actor-hosts.json',
    'actors/object-reader-001.json', 'actors/publisher-001.json',
    'actors/query-reader-001.json',  'actors/relay-001.json',
    'actors/subscriber-001.json',    'artifact-collection.json',
    'bundle.json',                   'chaos-hooks.json',
    'inventory/hosts.json',          'lifecycle.json',
    'topology-provider.json',
);

my $tmp          = tempdir(CLEANUP => 1);
my $fake_rex     = _write_fake_rex($tmp);
my $fake_rex_log = File::Spec->catfile($tmp, 'fake-rex.log');
local $ENV{OVERNET_BURNER_REX}          = $fake_rex;
local $ENV{OVERNET_BURNER_TEST_REX_LOG} = $fake_rex_log;

my @times  = map { sprintf '2026-06-27T14:00:%02dZ', $_ } 0 .. 59;
my $ledger = Overnet::Burner::RunLedger->create(
    scenario      => $scenario,
    scenario_path => $scenario_path,
    runs_dir      => "$tmp/runs",
    run_id        => 'rex-local-runner-001',
    now           => sub { shift @times },
    host_facts    => {
        hostname => 'builder-host',
        os       => 'linux',
        arch     => 'x86_64',
    },
    repo_sha    => 'abc123',
    rex_version => undef,
);
my $plan = Overnet::Burner::RunLedger->load_plan($ledger->{run_dir});

my $runner = Overnet::Burner::Runner->load(
    name    => 'rex-local',
    ledger  => $ledger,
    plan    => $plan,
    run_dir => $ledger->{run_dir},
);

is $runner->name, 'rex-local', 'loads rex-local runner by name';

my $summary = $runner->run_lifecycle;

is $summary->{runner}, 'rex-local', 'summary records runner name';
is $summary->{phases},
    {
    prepare => 'completed',
    start   => 'completed',
    observe => 'completed',
    stop    => 'completed',
    collect => 'completed',
    },
    'summary records completed base lifecycle phases';
is $summary->{actor_counts},
    {
    relays         => 1,
    publishers     => 1,
    subscribers    => 1,
    query_readers  => 1,
    object_readers => 1,
    total          => 5,
    },
    'summary retains actor counts';
is $summary->{rex_bundle},
    {
    path             => 'artifacts/rex',
    rendered         => 1,
    remote_execution => 'not_performed',
    files            => \@bundle_files,
    },
    'summary includes rendered Rex bundle metadata';
is [map { $_->{task} } @{$summary->{rex_tasks}}], \@rex_tasks, 'summary records Rex tasks from the rendered lifecycle';
is [map { $_->{status} } @{$summary->{rex_tasks}}],
    [('completed') x @rex_tasks],
    'summary records completed Rex task results';
is $summary->{rex_tasks}[0],
    {
    task       => 'bootstrap',
    status     => 'completed',
    bundle_dir => 'artifacts/rex',
    rexfile    => 'artifacts/rex/Rexfile',
    },
    'summary task result records bundle paths';

my $bundle_dir = File::Spec->catdir($ledger->{run_dir}, 'artifacts', 'rex');
ok -e File::Spec->catfile($bundle_dir, 'Rexfile'),        'rex-local renders Rexfile before task execution';
ok -e File::Spec->catfile($bundle_dir, 'lifecycle.json'), 'rex-local renders lifecycle artifact before task execution';

my $manifest = _read_json(File::Spec->catfile($ledger->{run_dir}, 'manifest.json'));
is $manifest->{rex_bundle}{path},             'artifacts/rex', 'manifest records rendered Rex bundle path';
is $manifest->{rex_bundle}{rendered},         1,               'manifest records rendered Rex bundle';
is $manifest->{rex_bundle}{remote_execution}, 'not_performed', 'manifest records local stub execution boundary';
ok !exists $manifest->{provider},           'manifest avoids ambiguous provider field';
ok !exists $manifest->{execution_provider}, 'manifest avoids execution provider field';

my $runner_log_path = File::Spec->catfile($ledger->{run_dir}, 'logs', 'runner.jsonl');
open my $log_fh, '<', $runner_log_path or die "open $runner_log_path: $!";
my @events = map { JSON::decode_json($_) } <$log_fh>;

is [map {"$_->{phase}:$_->{status}"} grep { !exists $_->{rex_task} } @events],
    [
    'prepare:started', 'prepare:completed', 'start:started', 'start:completed',
    'observe:started', 'observe:completed', 'stop:started',  'stop:completed',
    'collect:started', 'collect:completed',
    ],
    'base lifecycle runner events stay coherent';

my @task_events = grep { exists $_->{rex_task} } @events;
is [map {"$_->{rex_task}:$_->{status}"} @task_events],
    [map { ("$_:started", "$_:completed") } @rex_tasks],
    'runner log records Rex task execution event order';
is $task_events[0]{runner},     'rex-local',             'Rex task event records runner';
is $task_events[0]{phase},      'start',                 'Rex task event records base phase';
is $task_events[0]{bundle_dir}, 'artifacts/rex',         'Rex task event records bundle directory';
is $task_events[0]{rexfile},    'artifacts/rex/Rexfile', 'Rex task event records Rexfile path';

ok -e $fake_rex_log, 'rex-local invokes a Rex executable';
my @rex_invocations = _read_lines($fake_rex_log);
is \@rex_invocations,
    [map { join "\0", '-f', File::Spec->catfile($bundle_dir, 'Rexfile'), $_ } @rex_tasks],
    'rex-local shells out to Rex for each rendered lifecycle task';

my $artifact = _read_json(File::Spec->catfile($ledger->{run_dir}, 'artifacts', 'rex-local-runner.json'),);
is $artifact, $summary, 'rex-local writes deterministic summary artifact';

my $cli_tmp    = tempdir(CLEANUP => 1);
my $cli_run_id = 'cli-rex-local-001';
my $cli_run = `$^X $bin run --scenario $scenario_path --runs-dir $cli_tmp --run-id $cli_run_id --runner rex-local 2>&1`;
is $?, 0, 'CLI run --runner rex-local exits successfully';
like $cli_run,
    qr{\Acompleted\ run:\ \Q$cli_tmp/$cli_run_id\E\nwrote\ report:\ \Q$cli_tmp/$cli_run_id/report.json\E\n?\z}xm,
    'CLI run reports completed rex-local run directory and generated report';

my $cli_manifest = _read_json(File::Spec->catfile($cli_tmp, $cli_run_id, 'manifest.json'),);
is $cli_manifest->{status},               'completed',     'CLI rex-local manifest records completion';
is $cli_manifest->{runner}{name},         'rex-local',     'CLI rex-local manifest records selected runner';
is $cli_manifest->{rex_bundle}{path},     'artifacts/rex', 'CLI rex-local manifest records Rex bundle path';
is $cli_manifest->{rex_bundle}{rendered}, 1,               'CLI rex-local manifest records rendered Rex bundle';
is $cli_manifest->{lifecycle}{runner},    'rex-local',     'CLI rex-local manifest records lifecycle runner';
is [map { $_->{task} } @{$cli_manifest->{lifecycle}{rex_tasks}}], \@rex_tasks,
    'CLI rex-local lifecycle records Rex task results';
is scalar _read_lines($fake_rex_log), 2 * @rex_tasks, 'CLI rex-local also shells out to Rex tasks';
ok !exists $cli_manifest->{provider},           'CLI rex-local manifest avoids ambiguous provider field';
ok !exists $cli_manifest->{execution_provider}, 'CLI rex-local manifest avoids execution provider field';

my $external_tmp = tempdir(CLEANUP => 1);
my $marker       = File::Spec->catfile($external_tmp, 'external-command-ran');
my $command      = {
    start  => qq{python -c "open('$marker','w').write('start')"},
    stop   => 'pkill -f pyovernet.relay',
    health => 'curl -fsS http://127.0.0.1:9/health',
};
my $external_scenario = File::Spec->catfile($external_tmp, 'external-command.yml');
_write_yaml($external_scenario, _scenario_yaml($command));

my $external_run_id = 'external-command-rex-local';
my $external_run =
`$^X $bin run --scenario $external_scenario --runs-dir $external_tmp/runs --run-id $external_run_id --runner rex-local 2>&1`;
is $?, 0, 'rex-local run accepts external-command provider scenario';
like $external_run,
qr{\Acompleted\ run:\ \Q$external_tmp/runs/$external_run_id\E\nwrote\ report:\ \Q$external_tmp/runs/$external_run_id/report.json\E\n?\z}xm,
    'rex-local completes external-command provider run and generates report';
ok !-e $marker, 'rex-local does not execute provider command strings';

my $topology_provider = _read_json(
    File::Spec->catfile($external_tmp, 'runs', $external_run_id, 'artifacts', 'rex', 'topology-provider.json',),);
is $topology_provider->{relays}[0]{lifecycle},
    {
    health => {
        command   => $command->{health},
        execution => 'planned',
    },
    start => {
        command   => $command->{start},
        execution => 'planned',
    },
    stop => {
        command   => $command->{stop},
        execution => 'planned',
    },
    },
    'rex-local preserves provider command metadata as planned artifacts';
is scalar _read_lines($fake_rex_log), 3 * @rex_tasks, 'external-command rex-local run still only invokes Rex tasks';

my $relative_tmp      = tempdir(CLEANUP => 1);
my $relative_fake_rex = _write_fake_rex($relative_tmp);
my $relative_rex_log  = File::Spec->catfile($relative_tmp, 'fake-rex.log');
my $relative_runs     = "relative-rex-local-$$";
{
    local $ENV{OVERNET_BURNER_REX}          = $relative_fake_rex;
    local $ENV{OVERNET_BURNER_TEST_REX_LOG} = $relative_rex_log;
    my $relative_run =
        `$^X $bin run --scenario $scenario_path --runs-dir $relative_runs --run-id relative --runner rex-local 2>&1`;
    is $?, 0, 'CLI rex-local works with a relative runs-dir';
    like $relative_run,
qr{\Acompleted\ run:\ \Q$relative_runs/relative\E\nwrote\ report:\ \Q$relative_runs/relative/report.json\E\n?\z}xm,
        'relative runs-dir run reports completed run directory and generated report';
}
_remove_tree($relative_runs);

my $failure_tmp = tempdir(CLEANUP => 1);
local $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK} = 'warmup';
my $failed_run_id = 'cli-rex-local-failed';
my $failed_run =
    `$^X $bin run --scenario $scenario_path --runs-dir $failure_tmp --run-id $failed_run_id --runner rex-local 2>&1`;
is $? >> 8, 2, 'CLI rex-local fails when a Rex task fails';
like $failed_run, qr/Rex\ task\ command\ failed:/mx, 'CLI rex-local reports Rex task failure';

my $failed_manifest = _read_json(File::Spec->catfile($failure_tmp, $failed_run_id, 'manifest.json'),);
is $failed_manifest->{status},       'failed',    'failed rex-local manifest records failed status';
is $failed_manifest->{runner}{name}, 'rex-local', 'failed rex-local manifest records runner';
like $failed_manifest->{error}, qr/Rex\ task\ command\ failed:/mx, 'failed rex-local manifest records Rex task error';
is $failed_manifest->{rex_bundle}{path}, 'artifacts/rex',
    'failed rex-local manifest keeps rendered Rex bundle metadata';

my $failed_events     = _read_jsonl(File::Spec->catfile($failure_tmp, $failed_run_id, 'logs', 'runner.jsonl'),);
my @failed_rex_events = grep { exists $_->{rex_task} } @{$failed_events};
is [map {"$_->{rex_task}:$_->{status}"} @failed_rex_events],
    [
    'bootstrap:started', 'bootstrap:completed', 'deploy:started', 'deploy:completed',
    'start:started',     'start:completed',     'warmup:started', 'warmup:failed',
    ],
    'runner log records failed Rex task and stops later tasks';

my $signal_tmp      = tempdir(CLEANUP => 1);
my $signal_fake_rex = _write_fake_rex($signal_tmp);
my $signal_rex_log  = File::Spec->catfile($signal_tmp, 'fake-rex.log');
{
    local $ENV{OVERNET_BURNER_REX}          = $signal_fake_rex;
    local $ENV{OVERNET_BURNER_TEST_REX_LOG} = $signal_rex_log;
    local $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK};
    local $ENV{OVERNET_BURNER_TEST_REX_SIGNAL_TASK} = 'warmup';
    delete $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK};
    my $signal_run_id = 'cli-rex-local-signaled';
    my $signal_run =
        `$^X $bin run --scenario $scenario_path --runs-dir $signal_tmp --run-id $signal_run_id --runner rex-local 2>&1`;
    is $? >> 8, 2, 'CLI rex-local fails when a Rex task is killed by a signal';
    like $signal_run,   qr/Rex\ task\ command\ failed:.*ended\ by\ signal/mxs, 'signal failure reports a signal';
    unlike $signal_run, qr/exited\ with\ status\ 0/mxs, 'signal failure is not reported as exit status zero';
}

subtest 'rex-local fails the lifecycle in process when a Rex task fails' => sub {
    my $fail_tmp = tempdir(CLEANUP => 1);
    local $ENV{OVERNET_BURNER_TEST_REX_LOG}       = File::Spec->catfile($fail_tmp, 'fake-rex.log');
    local $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK} = 'warmup';

    my $fail_runner = _make_runner($fail_tmp, 'in-process-fail');
    my $completed   = eval { $fail_runner->run_lifecycle; 1 };
    my $error       = $@;
    ok !$completed, 'the lifecycle fails when a Rex task fails';
    like $error, qr/Rex\ task\ command\ failed:.*exited\ with\ status\ 42:\ fake\ rex\ failed\ task:\ warmup/mxs,
        'the failure reports the task exit status and its output';

    my %fields = $fail_runner->summary_fields;
    is $fields{rex_tasks}[-1],
        {
        task       => 'warmup',
        status     => 'failed',
        bundle_dir => 'artifacts/rex',
        rexfile    => 'artifacts/rex/Rexfile',
        },
        'the failed task result is recorded';
};

subtest 'rex-local reports a signal-ended Rex task in process' => sub {
    my $signal_run_tmp = tempdir(CLEANUP => 1);
    local $ENV{OVERNET_BURNER_TEST_REX_LOG} = File::Spec->catfile($signal_run_tmp, 'fake-rex.log');
    local $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK};
    local $ENV{OVERNET_BURNER_TEST_REX_SIGNAL_TASK} = 'warmup';
    delete $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK};

    my $signal_runner = _make_runner($signal_run_tmp, 'in-process-signal');
    my $completed     = eval { $signal_runner->run_lifecycle; 1 };
    my $error         = $@;
    ok !$completed, 'the lifecycle fails when a Rex task is killed by a signal';
    like $error, qr/Rex\ task\ command\ failed:.*ended\ by\ signal\ 15/mxs, 'the failure names the signal';
};

subtest 'rex-local captures command failures directly' => sub {
    my $capture_tmp = tempdir(CLEANUP => 1);
    my $runner      = _make_runner($capture_tmp, 'capture-edges');

    for my $case (
        [{command => ['true']},     'cwd',     'capture requires a working directory'],
        [{cwd     => $capture_tmp}, 'command', 'capture requires a command'],
    ) {
        my ($bad_args, $field, $label) = @{$case};
        my $captured  = eval { $runner->_capture_command(%{$bad_args}); 1 };
        my $bad_error = $@;
        ok !$captured, $label;
        like $bad_error, qr/\b$field\ is\ required\b/mx, "$label with a diagnostic";
    }

    my $silent = eval { $runner->_capture_command(cwd => $capture_tmp, command => ['/bin/sh', '-c', 'exit 5']); 1 };
    my $silent_error = $@;
    ok !$silent, 'a silent failing command still fails the capture';
    like $silent_error,   qr/exited\ with\ status\ 5/mx, 'the silent failure reports the exit status';
    unlike $silent_error, qr/status\ 5:/mx,              'the silent failure appends no output';

    my $entered = eval {
        $runner->_capture_command(
            cwd     => File::Spec->catdir($capture_tmp, 'missing-dir'),
            command => ['true'],
        );
        1;
    };
    my $chdir_error = $@;
    ok !$entered, 'a working directory that cannot be entered fails the capture';
    like $chdir_error, qr/exited\ with\ status\ 127/mx, 'the unenterable directory reports exit code 127';
};

subtest 'rex-local start validates the rendered lifecycle' => sub {
    my $doctored_tmp = tempdir(CLEANUP => 1);
    local $ENV{OVERNET_BURNER_TEST_REX_LOG} = File::Spec->catfile($doctored_tmp, 'fake-rex.log');

    my $doctored_runner = _make_runner($doctored_tmp, 'doctored-lifecycle');
    is $doctored_runner->_remote_execution_mode, 'not_performed', 'the base runner reports not_performed execution';

    my $unrendered       = eval { $doctored_runner->start; 1 };
    my $unrendered_error = $@;
    ok !$unrendered, 'start requires a rendered bundle';
    like $unrendered_error, qr/Rex\ bundle\ has\ not\ been\ rendered/mx, 'the missing bundle is reported';

    ok $doctored_runner->prepare, 'prepare renders the bundle';
    my $lifecycle_path = File::Spec->catfile($doctored_runner->{run_dir}, 'artifacts', 'rex', 'lifecycle.json');

    _write_yaml($lifecycle_path, '{}');
    ok $doctored_runner->start, 'a lifecycle without commands runs no tasks';

    _write_yaml($lifecycle_path, '{"commands":[{}]}');
    my $unnamed       = eval { $doctored_runner->start; 1 };
    my $unnamed_error = $@;
    ok !$unnamed, 'a lifecycle command without a task is rejected';
    like $unnamed_error, qr/Rex\ lifecycle\ task\ is\ required/mx, 'the missing task name is reported';

    _write_yaml($lifecycle_path, '{"commands":[{"rex_task":"unrendered-task"}]}');
    my $missing       = eval { $doctored_runner->start; 1 };
    my $missing_error = $@;
    ok !$missing, 'a task absent from the Rexfile is rejected before execution';
    like $missing_error, qr/Rex\ task\ not\ rendered\ in\ .*Rexfile:\ unrendered-task/mx,
        'the unrendered task is reported';
};

done_testing;

sub _make_runner {
    my ($dir, $run_id) = @_;

    my $run_ledger = Overnet::Burner::RunLedger->create(
        scenario      => $scenario,
        scenario_path => $scenario_path,
        runs_dir      => File::Spec->catdir($dir, 'runs'),
        run_id        => $run_id,
        now           => sub {'2026-06-27T15:00:00Z'},
        host_facts    => {hostname => 'builder-host', os => 'linux', arch => 'x86_64'},
        repo_sha      => 'abc123',
        rex_version   => undef,
    );
    my $run_plan = Overnet::Burner::RunLedger->load_plan($run_ledger->{run_dir});

    return Overnet::Burner::Runner->load(
        name    => 'rex-local',
        ledger  => $run_ledger,
        plan    => $run_plan,
        run_dir => $run_ledger->{run_dir},
    );
}

sub _write_fake_rex {
    my ($dir) = @_;
    my $path = File::Spec->catfile($dir, 'fake-rex');

    open my $fh, '>', $path or die "open $path: $!";
    print {$fh} <<'PERL';
#!/usr/bin/env perl
use strictures 2;

my $log = $ENV{OVERNET_BURNER_TEST_REX_LOG}
    or die "OVERNET_BURNER_TEST_REX_LOG is required\n";
open my $fh, '>>', $log or die "open $log: $!";
print {$fh} join("\0", @ARGV), "\n";
close $fh or die "close $log: $!";
for my $index (0 .. $#ARGV - 1) {
    next unless $ARGV[$index] eq '-f';
    die "Rexfile does not exist: $ARGV[$index + 1]\n"
        unless -f $ARGV[$index + 1];
}
my $fail_task = $ENV{OVERNET_BURNER_TEST_REX_FAIL_TASK};
if (defined $fail_task && @ARGV && $ARGV[-1] eq $fail_task) {
    print STDERR "fake rex failed task: $fail_task\n";
    exit 42;
}
my $signal_task = $ENV{OVERNET_BURNER_TEST_REX_SIGNAL_TASK};
if (defined $signal_task && @ARGV && $ARGV[-1] eq $signal_task) {
    print STDERR "fake rex signaled task: $signal_task\n";
    kill 'TERM', $$;
    exit 70;
}
print "fake rex: @ARGV\n";
exit 0;
PERL
    close $fh or die "close $path: $!";
    chmod 0755, $path or die "chmod $path: $!";

    return $path;
}

sub _scenario_yaml {
    my ($command) = @_;

    return <<"YAML";
run:
  name: external-command-relay
  duration: 60
  seed: 24680

topology:
  relays:
    count: 1
    provider: external-command
    command:
      start: $command->{start}
      stop: $command->{stop}
      health: $command->{health}
  publishers:
    count: 0
  subscribers:
    count: 0
  query_readers:
    count: 0
  object_readers:
    count: 0

workload:
  publish_rate_per_second: 0
YAML
}

sub _write_yaml {
    my ($path, $yaml) = @_;

    open my $fh, '>', $path or die "open $path: $!";
    print {$fh} $yaml;
    close $fh or die "close $path: $!";
    return;
}

sub _read_json {
    my ($path) = @_;

    return JSON::decode_json(_read_file($path));
}

sub _read_jsonl {
    my ($path) = @_;

    open my $fh, '<', $path or die "open $path: $!";
    my @records = map { JSON::decode_json($_) } <$fh>;
    close $fh or die "close $path: $!";
    return \@records;
}

sub _read_lines {
    my ($path) = @_;

    open my $fh, '<', $path or die "open $path: $!";
    chomp(my @lines = <$fh>);
    close $fh or die "close $path: $!";
    return @lines;
}

sub _read_file {
    my ($path) = @_;

    open my $fh, '<', $path or die "open $path: $!";
    local $/ = undef;
    return <$fh>;
}

sub _remove_tree {
    my ($path) = @_;

    return unless -e $path;

    if (-d $path) {
        opendir my $dh, $path or die "opendir $path: $!";
        my @entries = grep { $_ ne '.' && $_ ne '..' } readdir $dh;
        closedir $dh or die "closedir $path: $!";
        _remove_tree(File::Spec->catfile($path, $_)) for @entries;
        rmdir $path or die "rmdir $path: $!";
        return;
    }

    unlink $path or die "unlink $path: $!";
    return;
}
