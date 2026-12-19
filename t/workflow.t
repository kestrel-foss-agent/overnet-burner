use strictures 2;

use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use POSIX ();
use Test2::Mock;
use Test2::V0;

use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow;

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
