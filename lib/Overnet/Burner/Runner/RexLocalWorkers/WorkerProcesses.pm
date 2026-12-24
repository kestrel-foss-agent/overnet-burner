package Overnet::Burner::Runner::RexLocalWorkers::WorkerProcesses;

use strictures 2;
use Moo::Role;

use Carp qw(croak);
use File::Spec;
use Time::HiRes qw(sleep time);

our $VERSION = '0.001';

my $READY_TIMEOUT_SECONDS = 10;
my $KILL_GRACE_SECONDS    = 5;

sub _await_wave_ready {
    my ($self, $wave_actors) = @_;

    if (!@{$wave_actors}) {
        return 1;
    }

    my $workers_root = File::Spec->catdir(File::Spec->rel2abs($self->{run_dir}), 'workers');
    my $deadline     = time + $READY_TIMEOUT_SECONDS;
    my %pending      = map { $_->{id} => 1 } @{$wave_actors};

    while (time < $deadline) {
        my %ready;
        my %polled;
        for my $actor (@{$wave_actors}) {
            my $guest = $self->_guest_for($actor->{id});
            if ($polled{$guest->name}++) {
                next;
            }
            %ready = (%ready, map { $_ => 1 } @{$guest->ready_actors($workers_root)});
        }
        for my $actor (@{$wave_actors}) {
            if ($pending{$actor->{id}} && $ready{$actor->{id}}) {
                delete $pending{$actor->{id}};
                $self->_record_worker_event(actor_id => $actor->{id}, role => $actor->{role}, status => 'ready',);
            }
        }
        if (!%pending) {
            return 1;
        }

        for my $actor (@{$wave_actors}) {
            if (!$pending{$actor->{id}}) {
                next;
            }
            my $guest  = $self->_guest_for($actor->{id});
            my $handle = $self->{worker_pids}{$actor->{id}};
            my $status = $handle ? $guest->try_reap($handle) : undef;
            if (defined $status) {
                $self->_reap_worker($actor->{id}, $status);
                my %now_ready = map { $_ => 1 } @{$guest->ready_actors($workers_root)};
                if ($now_ready{$actor->{id}}) {
                    delete $pending{$actor->{id}};
                    $self->_record_worker_event(actor_id => $actor->{id}, role => $actor->{role}, status => 'ready',);
                    next;
                }
                croak "worker $actor->{id} exited before becoming ready\n";
            }
        }
        sleep 0.05;
    }

    my ($first) = grep { $pending{$_->{id}} } @{$wave_actors};
    croak "worker $first->{id} was not ready within ${READY_TIMEOUT_SECONDS}s\n";
}

sub _terminate_remaining_workers {
    my ($self) = @_;

    # Force every still-tracked worker process down and reap it: a graceful TERM
    # with a grace window, then KILL for anything that ignores it. Best-effort and
    # idempotent -- a no-op when nothing is left running -- so the normal exit
    # path, the lifecycle-failure cleanup, and the signal teardown can all call it.
    # Signalling is guarded so one unreachable guest cannot leave the rest of the
    # workers orphaned.
    if (!%{$self->{worker_pids}}) {
        return 1;
    }

    for my $signal (qw(TERM KILL)) {
        for my $actor_id (sort keys %{$self->{worker_pids}}) {
            eval { $self->_guest_for($actor_id)->signal($self->{worker_pids}{$actor_id}, $signal); 1 }
                or next;
        }
        $self->_reap_until(time + $KILL_GRACE_SECONDS);
        if (!%{$self->{worker_pids}}) {
            last;
        }
    }

    return 1;
}

sub _reap_until {
    my ($self, $deadline) = @_;

    while (%{$self->{worker_pids}} && time < $deadline) {
        if (!$self->_reap_pass) {
            sleep 0.05;
        }
    }

    return 1;
}

sub _reap_pass {
    my ($self) = @_;

    my $reaped = 0;
    for my $actor_id (sort keys %{$self->{worker_pids}}) {
        my $status = $self->_guest_for($actor_id)->try_reap($self->{worker_pids}{$actor_id});
        if (defined $status) {
            $self->_reap_worker($actor_id, $status);
            $reaped = 1;
        }
    }

    return $reaped;
}

sub _reap_worker {
    my ($self, $actor_id, $status) = @_;

    delete $self->{worker_pids}{$actor_id};
    my $exit_code = ($status & 127) ? undef : ($status >> 8);
    my %result    = (
        actor_id => $actor_id,
        status   => 'exited',
        defined $exit_code ? (exit_code => $exit_code) : (signal => ($status & 127)),
    );
    push @{$self->{worker_results}}, \%result;
    $self->_record_worker_event(%result);

    return 1;
}

1;

=head1 NAME

Overnet::Burner::Runner::RexLocalWorkers::WorkerProcesses - private worker process lifecycle

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  # Consumed privately by Overnet::Burner::Runner::RexLocalWorkers.

=head1 DESCRIPTION

Checks readiness and records exit status. Normal exit, interrupted runs and
failed runs use the same reaping and termination path.

=head1 SUBROUTINES/METHODS

No public methods; the runner owns the lifecycle interface.

=head1 DIAGNOSTICS

See L<Overnet::Burner::Runner::RexLocalWorkers>.

=head1 CONFIGURATION AND ENVIRONMENT

Uses the consuming runner's normalized scenario and per-run state.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

None known.

=head1 BUGS AND LIMITATIONS

Not a standalone runner or a scenario provider.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
