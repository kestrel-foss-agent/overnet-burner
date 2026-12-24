use strictures 2;

use English    qw(-no_match_vars);
use File::Temp ();
use Test2::Mock;
use Test2::V0;

use Overnet::Burner::Guest::Exec;
use Overnet::Burner::TopologyProvider;
use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow::RelayRestart;

is [Overnet::Burner::TopologyProvider->lifecycle_steps('restart')], [qw(stop start health)], 'restart sequencing';
is [Overnet::Burner::TopologyProvider->lifecycle_steps('start')],   [qw(start health)],      'start includes readiness';
is [Overnet::Burner::TopologyProvider->lifecycle_steps('stop')],    ['stop'], 'stop does not start a relay';

my $out      = File::Temp->newdir;
my $work     = File::Temp->newdir;
my $launcher = "$out/overnet-relay.pl";
write_file($launcher, "# controlled launch fixture\n1;\n");
chmod 0755, $launcher or die "chmod: $!";
local $ENV{PATH} = "$out:$ENV{PATH}";
local $ENV{OVERNET_BURNER_RELAY_BIN};
delete $ENV{OVERNET_BURNER_RELAY_BIN};

{
    local $ENV{PATH} = "$work";
    like dies { Overnet::Burner::Workflow::RelayRestart::_start({}); },
        qr/reference\ relay\ executable\ unavailable/mxs,
        'no installed launcher means no relay is started';
}

my @launched;
my @reaps;
my @signals;
my $guest = Overnet::Burner::Guest::Exec->new(name => 'local', role => 'relays');
my $mock  = Test2::Mock->new(class => 'Overnet::Burner::Guest::Exec');
$mock->override(
    launch => sub {
        my (undef, %args) = @_;
        push @launched, \%args;
        return 42;
    }
);
$mock->override(try_reap => sub { return shift @reaps; });
$mock->override(
    signal => sub {
        my (undef, $pid, $signal) = @_;
        push @signals, [$pid, $signal];
        return 1;
    }
);

my $state = {dir => $work, run_dir => "$out", control => 'none', proof_id => 'a' x 64, guest => $guest};
is Overnet::Burner::Workflow::RelayRestart::_start($state), {pass => 1, generation => 1},
    'first fingerprinted generation launches';
is $state->{bin}, $launcher, 'chooses the installed launcher on PATH';
ok !exists $launched[0]{env}{PERL5LIB}, 'child inherits normal Perl module resolution';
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

my $failed_dir  = File::Temp->newdir;
my $failed_path = "$failed_dir";
write_file("$failed_dir/store", "synthetic fixture\n");
my $failed = {dir => $failed_dir, pid => 42, guest => $guest};
undef $failed_dir;
@reaps = (15);
like dies { Overnet::Burner::Workflow::RelayRestart->cleanup($failed); }, qr/abnormal\ relay\ shutdown/mxs,
    'preserve shutdown failure';
ok !-e $failed_path,       'shutdown exception did not strand the private fixture';
ok !exists $failed->{pid}, 'abnormal exit was still reaped';
is $signals[-1], [42, 'TERM'], 'cleanup signaled only the owned child';

my $exited = {pid => 42, guest => $guest};
@reaps = (9);
like dies { Overnet::Burner::Workflow::RelayRestart::_health($exited); }, qr/did\ not\ become\ ready/mxs,
    'child exiting before readiness is not a successful start';
ok !exists $exited->{pid}, 'early exit was reaped';

# Deliver TERM exactly inside the second spawn, before launch returns its
# handle. The controller's outer handler can safely clean up only afterward.
for my $interrupt (qw(TERM INT)) {
    my $interrupted_dir  = File::Temp->newdir;
    my $interrupted_path = "$interrupted_dir";
    my $interrupted      = {
        dir      => $interrupted_dir,
        run_dir  => "$out",
        control  => 'none',
        proof_id => 'b' x 64,
        guest    => $guest,
    };
    undef $interrupted_dir;
    $mock->override(launch => sub { return 42; });
    Overnet::Burner::Workflow::RelayRestart::_start($interrupted);
    @reaps = (0, 15);
    Overnet::Burner::Workflow::RelayRestart::_stop($interrupted);
    $mock->override(
        launch => sub {
            kill $interrupt, $PROCESS_ID;
            return 42;
        }
    );
    {
        local $SIG{$interrupt} = sub {
            is $interrupted->{pid}, 42, "$interrupt cleanup sees the newly owned handle";
            like dies { Overnet::Burner::Workflow::RelayRestart->cleanup($interrupted); },
                qr/abnormal\ relay\ shutdown/mxs,
                'interrupted cleanup reports child shutdown error';
            die "controlled interrupt exit\n";
        };
        like dies { Overnet::Burner::Workflow::RelayRestart::_start($interrupted); },
            qr/controlled\ interrupt\ exit/mxs,
            "$interrupt is delivered after spawn";
    }
    ok !-e $interrupted_path, "$interrupt does not strand a staged launcher, store or logs";
}

my $lifecycle = Test2::Mock->new(class => 'Overnet::Burner::Workflow::RelayRestart');
my $elapsed   = 0;
$lifecycle->override(time  => sub { $elapsed += 2; return $elapsed; });
$lifecycle->override(sleep => sub { return; });
my $hung = {pid => 42, guest => $guest, health => "$out/never-ready"};
@reaps = ();
like dies { Overnet::Burner::Workflow::RelayRestart::_health($hung); }, qr/did\ not\ become\ ready/mxs,
    'missing readiness is bounded rather than mistaken for startup';
is $hung->{pid}, 42, 'timeout preserves the handle for cleanup';
@reaps = (undef, undef, 9);
like dies { Overnet::Burner::Workflow::RelayRestart::_stop($hung); }, qr/abnormal\ relay\ shutdown/mxs,
    'escalated shutdown never counts as a graceful restart';
is [@signals[-2 .. -1]], [[42, 'TERM'], [42, 'KILL']], 'bounded stop escalates only the owned child';
ok !exists $hung->{pid}, 'forced exit is reaped even though graceful restart failed';

# Readiness does not bless a build whose launcher changes while starting.
my $changed_dir   = File::Temp->newdir;
my $changed_state = {
    dir      => $changed_dir,
    run_dir  => "$out",
    control  => 'none',
    proof_id => 'c' x 64,
    guest    => $guest,
};
undef $changed_dir;
$mock->override(launch => sub { return 42; });
Overnet::Burner::Workflow::RelayRestart::_start($changed_state);
write_file($changed_state->{health}, json_text({status => 'ready'}));
write_file($launcher,                "# changed during setup\n1;\n");
like dies { Overnet::Burner::Workflow::RelayRestart::_health($changed_state); },
    qr/launcher\ changed\ during\ startup/mxs,
    'readiness fails if the source changes after the fixture was launched';
@reaps = (0);
ok(Overnet::Burner::Workflow::RelayRestart->cleanup($changed_state), 'cleanup discards an invalid startup');

my $unreaped = {pid => 42, guest => $guest};
@reaps = ();
like dies { Overnet::Burner::Workflow::RelayRestart::_stop($unreaped); }, qr/was\ not\ reaped/mxs,
    'both shutdown deadlines can expire without manufacturing reap evidence';
is $unreaped->{pid}, 42, 'an unreaped child is still owned for subsequent cleanup';

like dies { Overnet::Burner::Workflow::RelayRestart->run({control => 'none', run_dir => "$out"}); },
    qr/identity\ was\ not\ recorded/mxs, 'an absent creation identity blocks the workflow before launching a relay';

my $ordered = Test2::Mock->new(class => 'Overnet::Burner::Workflow');
$ordered->override(run_prepared => sub { die "cannot save initial evidence\n"; });
my $cleanup_attempted = 0;
$lifecycle->override(
    cleanup => sub {
        $cleanup_attempted++;
        die "fixture cleanup also failed\n";
    }
);
my $origin            = {run_id  => 'lifecycle', control => 'none', proof_id => 'd' x 64};
my $state_with_origin = {control => 'none', run_dir => "$out", run_id => 'lifecycle', origin => $origin};
like dies { Overnet::Burner::Workflow::RelayRestart->run($state_with_origin); },
    qr/cannot\ save\ initial\ evidence/mxs, 'cleanup errors cannot overwrite the original run error';
is $cleanup_attempted, 1, 'fixture cleanup is attempted after a journal error';

done_testing;
