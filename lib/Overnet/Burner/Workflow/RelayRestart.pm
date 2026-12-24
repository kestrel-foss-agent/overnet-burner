package Overnet::Burner::Workflow::RelayRestart;

use strictures 2;

use Carp             qw(croak);
use Cwd              qw(abs_path);
use Digest::SHA      qw(sha256_hex);
use English          qw(-no_match_vars);
use File::Path       qw(remove_tree);
use File::Temp       ();
use IPC::Cmd         qw(can_run);
use IO::Socket::INET ();
use Time::HiRes      qw(sleep time);

use Overnet::Burner::Workflow::RelayEvidence;
use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);
use Overnet::Burner::Workflow;
use Overnet::Burner::Workflow::RelayClient;

our $VERSION = '0.001';

sub run {
    my ($class, $s) = @_;
    my @names    = Overnet::Burner::Workflow::RelayEvidence->steps;
    my %registry = (
        start   => [action => \&_start,                                                 ['generation']],
        health  => [check  => \&_health,                                                ['generation']],
        publish => [action => \&Overnet::Burner::Workflow::RelayClient::publish_record, [qw(accepted writer_closed)]],
        'read-before'    => [check  => \&Overnet::Burner::Workflow::RelayClient::read_record, [qw(eose exact_match)]],
        'restart-stop'   => [action => \&_stop,                                               ['reaped']],
        'restart-start'  => [action => \&_start,                                              ['generation']],
        'restart-health' => [check  => \&_health,                                             ['generation']],
        'read-after'     => [check  => \&Overnet::Burner::Workflow::RelayClient::read_record, [qw(eose exact_match)]],
        release          => [action => \&_stop,                                               ['reaped']],
    );
    $s->{proof_id} = Overnet::Burner::Workflow::RelayEvidence->original_id($s->{origin}, $s->{run_id}, $s->{control});
    if (!defined $s->{proof_id}) {
        croak "relay proof identity was not recorded at run creation\n";
    }
    $s->{dir} = File::Temp->newdir;
    my $plan = {
        workflow_version => 1,
        provider         => 'relay-restart',
        control          => $s->{control},
        proof_id         => $s->{proof_id},
        steps            => [map { {id => $_, operation => $_} } @names],
    };
    my $ok = eval {
        Overnet::Burner::Workflow->run_prepared($plan, $s->{run_dir}, \%registry, $s);
        1;
    };
    my $error         = $EVAL_ERROR;
    my $cleaned       = eval { $class->cleanup($s); 1; };
    my $cleanup_error = $EVAL_ERROR;
    if (!$ok) {
        croak $error;
    }
    if (!$cleaned) {
        croak $cleanup_error;
    }
    write_file(
        "$s->{run_dir}/relay-cleanup.json",
        json_text({proof_id => $s->{proof_id}, owned_processes => 0, private_fixture_removed => 1}),
    );
    return 1;
}

sub _start {
    my ($s) = @_;
    if (!$s->{generation}) {
        my $bin = $ENV{OVERNET_BURNER_RELAY_BIN} // can_run('overnet-relay.pl');
        $s->{bin} = defined $bin ? abs_path($bin) : undef;
        if (!defined $s->{bin} || !-f $s->{bin}) {
            croak 'reference relay executable unavailable';
        }
        my $socket = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
            or croak 'cannot reserve local port';
        $s->{port} = $socket->sockport;
        close $socket or croak 'close local reservation';
        $s->{url}   = "ws://127.0.0.1:$s->{port}";
        $s->{store} = "$s->{dir}/store";
    }
    my $source      = read_file($s->{bin});
    my $fingerprint = sha256_hex($source);
    push @{$s->{fingerprints}}, $fingerprint;
    write_file(
        "$s->{run_dir}/relay-build.json",
        json_text(
            {
                proof_id        => $s->{proof_id},
                launcher_sha256 => $s->{fingerprints}[0],
                launchers       => $s->{fingerprints},
                perl_version    => "$PERL_VERSION",
                client_version  => $Net::Nostr::Client::VERSION,
            }
        ),
    );
    croak 'launcher changed between starts' if $fingerprint ne $s->{fingerprints}[0];
    if ($s->{generation} && $s->{control} eq 'empty-store') {

        # Change only the disposable run's file, after the first child was reaped.
        rename $s->{store}, "$s->{dir}/withheld" or croak 'cannot isolate seeded fixture';
    }
    $s->{generation}++;
    $s->{health} = "$s->{dir}/health-$s->{generation}";

    # Run the bytes just fingerprinted, not a second read of a mutable path.
    my $launcher = "$s->{dir}/launcher-$s->{generation}.pl";
    write_file($launcher, $source);
    my @argv = (
        $EXECUTABLE_NAME, $launcher,   '--host',        '127.0.0.1', '--port', $s->{port},
        '--store-file',   $s->{store}, '--health-file', $s->{health},
    );

    # Guest::Exec launches a shell. exec makes its waitable child the actual
    # relay; no process discovery, process-name matching, or pidfiles.
    my $command = 'exec ' . join q{ }, map { _shell_quote($_) } @argv;
    my $pending;
    my ($int, $term) = @SIG{qw(INT TERM)};
    {
        # Do not let cleanup race the narrow fork-to-handle handoff.
        local $SIG{INT}  = sub { $pending = 'INT'; };
        local $SIG{TERM} = sub { $pending = 'TERM'; };
        $s->{pid} = $s->{guest}->launch(
            command => $command,
            stdout  => "$s->{dir}/stdout",
            stderr  => "$s->{dir}/stderr",
        );
    }
    if (defined $pending) {
        my $previous = $pending eq 'INT' ? $int : $term;
        if (ref $previous eq 'CODE') {
            $previous->($pending);
        } else {
            kill $pending, $PROCESS_ID;
        }
    }
    return {pass => 1, generation => $s->{generation}};
}

sub _shell_quote {
    my ($value) = @_;
    $value =~ s/'/'"'"'/gmxs;
    return "'$value'";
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
            croak 'launcher changed during startup'
                if sha256_hex(read_file($s->{bin})) ne $s->{fingerprints}[-1];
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
    if (!defined $s->{dir}) {
        return 1;
    }
    my $stopped = eval {
        if (defined $s->{pid}) {
            _stop($s);
        }
        1;
    };
    my $shutdown_error    = $EVAL_ERROR;
    my $private_directory = "$s->{dir}";
    remove_tree($private_directory, {safe => 1});
    delete $s->{dir};
    if (!$stopped) {
        croak $shutdown_error;
    }
    croak 'private fixture not removed' if -e $private_directory;
    return 1;
}

1;

=head1 NAME

Overnet::Burner::Workflow::RelayRestart - Local relay recovery rehearsal in a provisioned Burner run

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  Overnet::Burner::Workflow::RelayRestart->run($state);

=head1 DESCRIPTION

See F<docs/relay-restart.md> for the observation, control and cleanup contract.

=head1 SUBROUTINES/METHODS

=head2 run

Execute the required ordered operations and clean up the owned resources.

=head2 cleanup

Stop any remaining child and release temporary fixture state.

=head1 DIAGNOSTICS

Lifecycle faults are journaled separately from loss of a known record.

=head1 CONFIGURATION AND ENVIRONMENT

The default launcher is C<overnet-relay.pl> on PATH. Set
C<OVERNET_BURNER_RELAY_BIN> to select a different trusted launcher.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

This workflow does not target external relay deployments.

=head1 BUGS AND LIMITATIONS

The launcher fingerprint does not attest to the dependency tree.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
