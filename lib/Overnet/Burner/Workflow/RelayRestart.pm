package Overnet::Burner::Workflow::RelayRestart;

use strictures 2;

use Carp          qw(croak);
use Cwd           qw(abs_path);
use Digest::SHA   qw(sha256_hex);
use English       qw(-no_match_vars);
use File::Spec;
use File::Temp    ();
use FindBin;
use IO::Socket::INET;
use Time::HiRes   qw(sleep time);

use Overnet::Burner::Workflow::RelayEvidence;
use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow;
use Overnet::Burner::Workflow::RelayClient;

our $VERSION = '0.001';

sub run {
  my ($class, $s) = @_;
  my @names = Overnet::Burner::Workflow::RelayEvidence->steps;
  my %registry = (
    start => [action => \&_start, ['generation']],
    health => [check => \&_health, ['generation']],
    publish => [action => \&Overnet::Burner::Workflow::RelayClient::publish_record, [qw(accepted writer_closed)]],
    'read-before' => [check => \&Overnet::Burner::Workflow::RelayClient::read_record, [qw(eose exact_match)]],
    'restart-stop' => [action => \&_stop, ['reaped']],
    'restart-start' => [action => \&_start, ['generation']],
    'restart-health' => [check => \&_health, ['generation']],
    'read-after' => [check => \&Overnet::Burner::Workflow::RelayClient::read_record, [qw(eose exact_match)]],
    release => [action => \&_stop, ['reaped']],
  );
  my $plan = {workflow_version => 1, provider => 'relay-restart', control => $s->{control},
    steps => [map { {id => $_, operation => $_} } @names]};
  $s->{dir} = File::Temp->newdir;
  my $ok = eval {
    Overnet::Burner::Workflow->run_prepared($plan, $s->{run_dir}, \%registry, $s);
    1;
  };
  my $error = $EVAL_ERROR;
  $class->cleanup($s);
  write_file("$s->{run_dir}/relay-cleanup.json", json_text({owned_processes => 0, private_fixture_removed => 1}));
  croak $error unless $ok;
  return 1;
}

sub _start {
  my ($s) = @_;
  if (!$s->{generation}) {
    my $bin = $ENV{OVERNET_BURNER_RELAY_BIN} // "$FindBin::Bin/../../relay-perl/bin/overnet-relay.pl";
    $s->{bin} = abs_path($bin);
    croak 'reference relay executable unavailable' unless defined $s->{bin} && -f $s->{bin};
    my $socket = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
      or croak 'cannot reserve local port';
    $s->{port} = $socket->sockport;
    close $socket or croak 'close local reservation';
    $s->{url} = "ws://127.0.0.1:$s->{port}";
    $s->{store} = "$s->{dir}/store";
    write_file("$s->{run_dir}/relay-build.json", json_text({
      launcher_sha256 => sha256_hex(read_file($s->{bin})), perl_version => "$PERL_VERSION",
      client_version => $Net::Nostr::Client::VERSION,
    }));
  } elsif ($s->{control} eq 'empty-store') {
    # Change only the disposable run's file, after the first child was reaped.
    rename $s->{store}, "$s->{dir}/withheld" or croak 'cannot isolate seeded fixture';
  }
  $s->{generation}++;
  $s->{health} = "$s->{dir}/health-$s->{generation}";
  my @argv = ($EXECUTABLE_NAME, $s->{bin}, '--host', '127.0.0.1', '--port', $s->{port},
    '--store-file', $s->{store}, '--health-file', $s->{health});
  # Guest::Exec launches a shell. exec makes its waitable child the actual
  # relay; no process discovery, process-name matching, or pidfiles.
  my $command = 'exec ' . join q{ }, map { my $v = $_; $v =~ s/'/'"'"'/gmxs; "'$v'" } @argv;
  $s->{pid} = $s->{guest}->launch(command => $command, stdout => "$s->{dir}/stdout", stderr => "$s->{dir}/stderr");
  return {pass => 1, generation => $s->{generation}};
}

sub _health {
  my ($s) = @_;
  my $end = time + 10;
  while (time < $end) {
    if (defined $s->{guest}->try_reap($s->{pid})) {
      delete $s->{pid};
      last;
    }
    if (-s $s->{health} && (read_json_file($s->{health})->{status} // q{}) eq 'ready') {
      return {pass => 1, generation => $s->{generation}};
    }
    sleep 0.05;
  }
  croak 'owned relay did not become ready';
}

sub _stop {
  my ($s) = @_;
  my $pid = $s->{pid};
  for my $signal (qw(TERM KILL)) {
    $s->{guest}->signal($pid, $signal);
    my $end = time + 5;
    while (time < $end) {
      my $exit = $s->{guest}->try_reap($pid);
      if (defined $exit) {
        delete $s->{pid};
        # A forced or abnormal exit is not a successful graceful restart.
        croak 'abnormal relay shutdown' if $signal eq 'KILL' || $exit != 0;
        return {pass => 1, reaped => 1};
      }
      sleep 0.05;
    }
  }
  croak 'owned relay was not reaped';
}

sub cleanup {
  my ($class, $s) = @_;
  return 1 unless defined $s->{dir};
  _stop($s) if defined $s->{pid};
  my $private_directory = "$s->{dir}";
  delete $s->{dir};
  croak 'private fixture not removed' if -e $private_directory;
  return 1;
}

1;

=head1 NAME

Overnet::Burner::Workflow::RelayRestart - Local relay recovery rehearsal in a provisioned Burner run

=head1 DESCRIPTION

See F<docs/relay-restart.md> for the observation, control and cleanup contract.

=head1 SUBROUTINES/METHODS

=head2 run

Execute the required ordered operations and clean up the owned resources.

=head2 cleanup

Stop any remaining child and release temporary fixture state.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
