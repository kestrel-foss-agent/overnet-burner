use strictures 2;

use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use POSIX ();
use Test2::Mock;
use Test2::V0;

use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow::SampleArchive;

# Retain a handle on the reviewed operation table for provider-boundary tests.
# Ordinary scenarios and CLI subprocesses still use the actual provider.
my $operations = Overnet::Burner::Workflow::SampleArchive->operations;
{
    my $mock = Test2::Mock->new(class => 'Overnet::Burner::Workflow::SampleArchive');
    $mock->override(operations => sub { return $operations; });
    require Overnet::Burner::Workflow;
}

my $root     = "$FindBin::Bin/..";
my $bin      = "$root/bin/overnet-burner";
my $example  = "$root/scenarios/workflow-local-restore.yml";
my $tmp      = tempdir(CLEANUP => 1);
my $scenario = "$tmp/case.yml";

sub run_cli {
    my ($file, $name) = @_;
    my $dir         = File::Spec->catdir($tmp, $name);
    my $code        = system {$^X} $^X, $bin, 'workflow', '--scenario', $file, '--run-dir', $dir;
    my $report_path = File::Spec->catfile($dir, 'workflow-report.json');
    return ($code >> 8, -f $report_path ? read_json_file($report_path) : undef);
}

sub source_with {
    my (@ops) = @_;
    return join "\n", 'workflow_version: 1', 'provider: sample-archive', 'steps:',
        (map {"  - {id: step-$_, operation: $_}"} @ops), q{};
}

my ($status, $ok) = run_cli($example, 'good');
is $status,                                0,                'published CLI succeeds only after required steps';
is $ok->{verdict},                         'passed',         'explicit workflow verdict';
is [map { $_->{status} } @{$ok->{steps}}], [('passed') x 4], 'every step positively observed';
is [map { $_->{operation} } @{$ok->{steps}}], [qw(seed backup restore restored-matches-source)],
    'declared order preserved';
is $ok->{steps}[-1]{evidence}, {source_bytes => 21, restored_bytes => 21, bytes_equal => 1},
    'byte counts and comparison are observable evidence';
unlike json_text($ok), qr/synthetic\ club\ guide/mx, 'public result does not copy fixture content';
ok -f "$tmp/good/workflow-plan.json", 'validated plan is retained beside result';
my ($reuse) = run_cli($example, 'good');
isnt $reuse,                                         0,   'an existing result directory cannot be reused';
is read_json_file("$tmp/good/workflow-report.json"), $ok, 'repeat attempt did not overwrite evidence';

write_file($scenario, source_with(qw(seed restored-matches-source backup)));
my ($bad_status, $bad) = run_cli($scenario, 'bad');
isnt $bad_status,   0,        'a failed check exits nonzero';
is $bad->{verdict}, 'failed', 'failed assertion is not smoke success';
is [map { $_->{status} } @{$bad->{steps}}], [qw(passed failed not_run)],
    'later steps do not run after failed observation';
is $bad->{steps}[1]{evidence}{bytes_equal}, 0, 'negative comparison captured';

write_file($scenario, source_with(qw(restored-matches-source seed)));
my ($missing_status, $missing) = run_cli($scenario, 'missing');
isnt $missing_status,   0,            'a missing observation exits nonzero';
is $missing->{verdict}, 'incomplete', 'no source to compare is not a passing check';
is [map { $_->{reason} } @{$missing->{steps}}], [qw(no_observation not_reached)],
    'unobservable and never attempted steps distinguished';

for my $case (
    [source_with('seed'),                                qr/at\ least\ one\ check/mx,        'action-only workflow'],
    [source_with(qw(seed seed restored-matches-source)), qr/unique/mx,                       'duplicate id'],
    [source_with('unknown'),                             qr/unknown\ workflow\ operation/mx, 'unknown operation'],
    [read_file($example) . "command: ignored\n",         qr/unknown\ workflow\ field/mx,     'extra shell field'],
    [read_file($example) . "---\n{}\n",                  qr/exactly\ one/mx, 'multiple workflow documents'],
) {
    write_file($scenario, $case->[0]);
    like dies { Overnet::Burner::Workflow->load_file($scenario) }, $case->[1], "$case->[2] rejected before execution";
}

subtest 'invalid plan fields are rejected before any run directory is created' => sub {
    my $valid = {
        workflow_version => 1,
        provider         => 'sample-archive',
        steps            => [{id => 'check', operation => 'restored-matches-source'}],
    };
    my @cases = (
        ['top-level sequence', [], qr/expected\ a\ workflow\ mapping/mx],
        ['missing version',    {%{$valid}, workflow_version => undef},          qr/unsupported\ workflow_version/mx],
        ['version mapping',    {%{$valid}, workflow_version => {}},             qr/unsupported\ workflow_version/mx],
        ['unexpected version', {%{$valid}, workflow_version => 2},              qr/unsupported\ workflow_version/mx],
        ['missing provider',   {%{$valid}, provider         => undef},          qr/unknown\ workflow\ provider/mx],
        ['provider list',      {%{$valid}, provider         => []},             qr/unknown\ workflow\ provider/mx],
        ['unknown provider',   {%{$valid}, provider         => 'unregistered'}, qr/unknown\ workflow\ provider/mx],
        ['missing steps',      {%{$valid}, steps => undef},     qr/steps\ must\ be\ a\ non-empty\ sequence/mx],
        ['empty steps',        {%{$valid}, steps => []},        qr/steps\ must\ be\ a\ non-empty\ sequence/mx],
        ['non-mapping step',   {%{$valid}, steps => ['check']}, qr/expected\ a\ workflow\ mapping/mx],
    );
    my $first = $valid->{steps}[0];
    for my $bad (
        ['missing id',        {id        => undef},    qr/short,\ unique/mx],
        ['id mapping',        {id        => {}},       qr/short,\ unique/mx],
        ['invalid id',        {id        => 'bad id'}, qr/short,\ unique/mx],
        ['missing operation', {operation => undef},    qr/unknown\ workflow\ operation/mx],
        ['operation list',    {operation => []},       qr/unknown\ workflow\ operation/mx],
    ) {
        push @cases, [$bad->[0], {%{$valid}, steps => [{%{$first}, %{$bad->[1]}}]}, $bad->[2]];
    }

    my $dir = "$tmp/rejected";
    for my $case (@cases) {
        my ($name, $plan, $error) = @{$case};
        write_file($scenario, json_text($plan));
        like dies { Overnet::Burner::Workflow->run_file($scenario, $dir) }, $error, "$name rejected before execution";
        ok !-e $dir, "$name did not create a run directory";
    }
};

subtest 'archive prerequisites and exact contents are checked' => sub {
    for my $action (qw(backup restore)) {
        write_file($scenario, source_with($action, 'restored-matches-source'));
        my $report = Overnet::Burner::Workflow->run_file($scenario, "$tmp/no-$action-input");
        is $report->{verdict}, 'failed', "$action missing its input is a failed workflow";
        is [map { $_->{reason} } @{$report->{steps}}], [qw(condition_not_met not_reached)],
            'the comparison is not attempted after the failed copy';
    }

    my $state   = tempdir(CLEANUP => 1);
    my $compare = $operations->{'restored-matches-source'}[1];
    is $compare->($state), undef, 'no source gives no observation';
    write_file(File::Spec->catfile($state, 'source'), "right\n");
    is $compare->($state), {pass => 0, source_bytes => 6, restored_bytes => 0, bytes_equal => 0},
        'a missing restoration does not pass';
    write_file(File::Spec->catfile($state, 'restored'), "wrong\n");
    is $compare->($state), {pass => 0, source_bytes => 6, restored_bytes => 6, bytes_equal => 0},
        'a same-size restoration with different bytes does not pass';
    my $complete = Overnet::Burner::Workflow->run_file($example, "$tmp/library-pass");
    is $complete->{verdict}, 'passed', 'the checked real restore is the positive control';
    is $complete->{steps}[-1]{evidence}, {source_bytes => 21, restored_bytes => 21, bytes_equal => 1},
        'the positive result carries all required evidence';
};

subtest 'a provider must supply valid evidence as well as a passing result' => sub {
    write_file($scenario, source_with(qw(seed restored-matches-source backup)));
    for my $case (
        ['absent', {}, undef],
        ['array',  {restored_bytes => [21]},                      qr/\[21\]/mx],
        ['text',   {restored_bytes => 'private provider detail'}, qr/private\ provider\ detail/mx],
    ) {
        my ($name, $bad_value, $redacted) = @{$case};
        local $operations->{'restored-matches-source'}[1] =
            sub { return {pass => 1, source_bytes => 21, bytes_equal => 1, %{$bad_value}}; };

        my $report = Overnet::Burner::Workflow->run_file($scenario, "$tmp/evidence-$name");
        is $report->{verdict}, 'incomplete', "$name evidence cannot increment to pass";
        is [map { $_->{reason} } @{$report->{steps}}], [qw(observed missing_evidence not_reached)],
            'invalid observation is distinct from success and stops later steps';
        is $report->{steps}[1]{evidence}, {source_bytes => 21, bytes_equal => 1},
            'only valid declared observations retained';
        is $report->{steps}[1]{missing_evidence_fields}, ['restored_bytes'], 'only the missing field name is recorded';
        is read_json_file("$tmp/evidence-$name/workflow-report.json"), $report, 'saved verdict and evidence agree';
        unlike json_text($report), $redacted, 'invalid observation values are not retained' if defined $redacted;
    }
};

subtest 'incomplete evidence does not erase an observed failed check' => sub {
    write_file($scenario, source_with(qw(seed restored-matches-source backup)));
    local $operations->{'restored-matches-source'}[1] = sub {
        return {
            pass           => 0,
            source_bytes   => 21,
            restored_bytes => 'private provider detail',
            unrelated      => 'never declared',
        };
    };

    my $dir    = "$tmp/failed-with-incomplete-evidence";
    my $report = Overnet::Burner::Workflow->run_file($scenario, $dir);
    is $report->{verdict}, 'failed', 'known failure wins over incomplete evidence';
    is [map { $_->{status} } @{$report->{steps}}], [qw(passed failed not_run)],
        'the check ran and failed; the following action did not run';
    is [map { $_->{reason} } @{$report->{steps}}], [qw(observed condition_not_met not_reached)],
        'the primary failure reason survives';
    is $report->{steps}[1]{missing_evidence_fields}, [qw(restored_bytes bytes_equal)],
        'names of invalid and absent evidence are recorded in provider order';
    is $report->{steps}[1]{evidence}, {source_bytes => 21}, 'only valid declared evidence is recorded';
    my $saved = read_file("$dir/workflow-report.json");
    is read_json_file("$dir/workflow-report.json"), $report, 'saved report preserves failure and evidence status';
    unlike $saved, qr/private\ provider\ detail|unrelated|never\ declared/mx,
        'the report never publishes invalid values or undeclared fields';
};

subtest 'a malformed provider result cannot be taken as success' => sub {
    write_file($scenario, source_with(qw(seed restored-matches-source)));
    for my $case (
        ['scalar',  'not a result'],
        ['missing', {source_bytes => 21, restored_bytes => 21, bytes_equal => 1}],
        ['array',   {source_bytes => 21, restored_bytes => 21, bytes_equal => 1, pass => [1]}],
    ) {
        my ($name, $malformed) = @{$case};
        local $operations->{'restored-matches-source'}[1] = sub { return $malformed; };
        my $report = Overnet::Burner::Workflow->run_file($scenario, "$tmp/result-$name");
        is $report->{verdict},           'failed',            "malformed $name result is not a pass";
        is $report->{steps}[-1]{reason}, 'condition_not_met', 'no explicit pass was observed';
    }
};

{
    my $mock = Test2::Mock->new(class => 'Overnet::Burner::Workflow::SampleArchive');
    $mock->override(read_file => sub { die "fixture detail must stay private"; });
    my $report = Overnet::Burner::Workflow->run_file($example, "$tmp/provider-failure");
    is $report->{steps}[-1]{reason}, 'provider_error', 'provider exception fails the check';
    unlike json_text($report), qr/fixture\ detail/mxs, 'exception text not included in evidence';
}
{
    my $pid = fork;
    die "fork failed" if !defined $pid;
    if (!$pid) {
        my $mock = Test2::Mock->new(class => 'Overnet::Burner::Workflow::SampleArchive');
        $mock->override(read_file => sub { POSIX::_exit(37); });
        Overnet::Burner::Workflow->run_file($example, "$tmp/interrupted");
        POSIX::_exit(2);
    }
    waitpid $pid, 0;
    is $? >> 8, 37, 'interrupted during check, not after it';
    my $report = read_json_file("$tmp/interrupted/workflow-report.json");
    is $report->{verdict},           'incomplete',  'interrupted run has no pass';
    is $report->{steps}[-1]{status}, 'unconfirmed', 'interrupted action not mistaken for not attempted';
}
done_testing;
