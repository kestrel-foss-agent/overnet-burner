use strictures 2;

use English qw(-no_match_vars);
use File::Temp ();
use Test2::Mock;
use Test2::V0;

use Overnet::Burner::Guest::Exec;
use Overnet::Burner::TopologyProvider;
use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow::RelayRestart;

is [Overnet::Burner::TopologyProvider->lifecycle_steps('restart')], [qw(stop start health)], 'restart sequencing';
is [Overnet::Burner::TopologyProvider->lifecycle_steps('start')], [qw(start health)], 'start includes readiness';
is [Overnet::Burner::TopologyProvider->lifecycle_steps('stop')], ['stop'], 'stop does not start a relay';

my $out = File::Temp->newdir;
my $work = File::Temp->newdir;
my $launcher = "$out/trusted.pl";
write_file($launcher, "# controlled launch fixture\n1;\n");
local $ENV{OVERNET_BURNER_RELAY_BIN} = $launcher;

my @launched;
my @reaps;
my @signals;
my $guest = Overnet::Burner::Guest::Exec->new(name => 'local', role => 'relays');
my $mock = Test2::Mock->new(class => 'Overnet::Burner::Guest::Exec');
$mock->override(launch => sub {
  my (undef, %args) = @_;
  push @launched, \%args;
  return 42;
});
$mock->override(try_reap => sub { return shift @reaps; });
$mock->override(signal => sub {
  my (undef, $pid, $signal) = @_;
  push @signals, [$pid, $signal];
  return 1;
});

my $state = {dir => $work, run_dir => "$out", control => 'none', proof_id => 'a' x 64, guest => $guest};
is Overnet::Burner::Workflow::RelayRestart::_start($state), {pass => 1, generation => 1},
  'first fingerprinted generation launches';
is read_file("$work/launcher-1.pl"), read_file($launcher), 'only recorded launcher bytes go to the owned child';
like $launched[0]{command}, qr/launcher-1[.]pl/mxs, 'start uses the snapshot, not the mutable source pathname';
write_file($state->{health}, json_text({status => 'ready'}));
is Overnet::Burner::Workflow::RelayRestart::_health($state), {pass => 1, generation => 1}, 'that process became ready';

@reaps = (0);
is Overnet::Burner::Workflow::RelayRestart::_stop($state), {pass => 1, reaped => 1}, 'old child reaped before restart';
write_file($launcher, "# changed but still valid\n1;\n");
like dies { Overnet::Burner::Workflow::RelayRestart::_start($state); }, qr/launcher\ changed/mxs,
  'start refuses changed implementation despite valid local launcher';
is scalar(@launched), 1, 'changed implementation never launched';
my $build = read_json_file("$out/relay-build.json");
isnt $build->{launchers}[0], $build->{launchers}[1], 'both inspected fingerprints retained';
undef $work;
ok(Overnet::Burner::Workflow::RelayRestart->cleanup($state), 'discard private copy after refused restart');
ok(Overnet::Burner::Workflow::RelayRestart->cleanup($state), 'repeat cleanup is harmless');

my $failed_dir = File::Temp->newdir;
my $failed_path = "$failed_dir";
write_file("$failed_dir/store", "synthetic fixture\n");
my $failed = {dir => $failed_dir, pid => 42, guest => $guest};
undef $failed_dir;
@reaps = (15);
like dies { Overnet::Burner::Workflow::RelayRestart->cleanup($failed); }, qr/abnormal\ relay\ shutdown/mxs,
  'preserve shutdown failure';
ok !-e $failed_path, 'shutdown exception did not strand the private fixture';
ok !exists $failed->{pid}, 'abnormal exit was still reaped';
is $signals[-1], [42, 'TERM'], 'cleanup signaled only the owned child';

my $exited = {pid => 42, guest => $guest};
@reaps = (9);
like dies { Overnet::Burner::Workflow::RelayRestart::_health($exited); }, qr/did\ not\ become\ ready/mxs,
  'child exiting before readiness is not a successful start';
ok !exists $exited->{pid}, 'early exit was reaped';

# Deliver TERM exactly inside the second spawn, before launch returns its
# handle. The controller's outer handler can safely clean up only afterward.
my $interrupted_dir = File::Temp->newdir;
my $interrupted_path = "$interrupted_dir";
my $interrupted = {
  dir => $interrupted_dir, run_dir => "$out", control => 'none', proof_id => 'b' x 64, guest => $guest,
};
undef $interrupted_dir;
Overnet::Burner::Workflow::RelayRestart::_start($interrupted);
@reaps = (0, 15);
Overnet::Burner::Workflow::RelayRestart::_stop($interrupted);
$mock->override(launch => sub {
  kill 'TERM', $PROCESS_ID;
  return 42;
});
{
  local $SIG{TERM} = sub {
    is $interrupted->{pid}, 42, 'TERM cleanup sees the newly owned handle';
    like dies { Overnet::Burner::Workflow::RelayRestart->cleanup($interrupted); }, qr/abnormal\ relay\ shutdown/mxs,
      'interrupted cleanup reports child shutdown error';
    die "controlled TERM exit\n";
  };
  like dies { Overnet::Burner::Workflow::RelayRestart::_start($interrupted); }, qr/controlled\ TERM\ exit/mxs,
    'pending interruption is delivered after spawn';
}
ok !-e $interrupted_path, 'interrupt does not strand a staged launcher, store or logs';

done_testing;
