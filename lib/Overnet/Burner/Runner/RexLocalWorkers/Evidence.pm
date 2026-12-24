package Overnet::Burner::Runner::RexLocalWorkers::Evidence;

use strictures 2;
use Moo::Role;

use File::Basename qw(dirname);
use File::Path     qw(make_path);
use File::Spec;
use POSIX       qw(strftime);
use Time::HiRes qw(time);

use Overnet::Burner::Util qw(json_text write_file);

our $VERSION = '0.001';

# subscription_fanout compares a subscriber's receive time against a
# publisher's sent_at stamp, which crosses two clocks once actors run on
# different hosts. Recording each guest's clock offset relative to the
# controller lets the report tell an honest cross-host fanout number from a
# clock-skew artifact. Local guests share the controller clock, so their
# offset is zero by construction.
sub _capture_guest_clocks {
    my ($self) = @_;

    my %seen;
    my @guests =
        grep { !$seen{$_->name}++ } (@{$self->{worker_guests} || []}, @{$self->{relay_guests} || []});

    my @records = map { $self->_measure_guest_clock($_) } @guests;

    write_file(
        File::Spec->catfile($self->{run_dir}, 'clocks.json'),
        json_text(
            {
                measured_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
                guests      => \@records,
            }
        ),
    );

    return 1;
}

sub _measure_guest_clock {
    my ($self, $guest) = @_;

    my %reading = (name => $guest->name, transport => $guest->transport, role => $guest->role);

    # A guest with the controller's own clock has no offset and needs no probe.
    if ($guest->transport eq 'exec') {
        $reading{offset_ms}     = 0;
        $reading{round_trip_ms} = 0;
        return \%reading;
    }

    my $before  = time * 1000;
    my $outcome = eval { $guest->run_command(command => 'date +%s%N') };
    my $after   = time * 1000;

    my ($nanoseconds) = (ref $outcome eq 'HASH' && defined $outcome->{stdout}) ? $outcome->{stdout} =~ /(\d+)/mxs : ();
    if (defined $nanoseconds && ref $outcome eq 'HASH' && ($outcome->{exit_code} // -1) == 0) {
        my $guest_ms = $nanoseconds / 1_000_000;
        my $midpoint = ($before + $after) / 2;
        $reading{offset_ms}     = 0 + sprintf('%.1f', $guest_ms - $midpoint);
        $reading{round_trip_ms} = 0 + sprintf('%.1f', $after - $before);
    } else {
        $reading{offset_ms}     = undef;
        $reading{round_trip_ms} = undef;
    }

    return \%reading;
}

sub _collect_worker_evidence {
    my ($self) = @_;

    my $plan = $self->{plan};
    my @collected;
    my $aggregated = q{};
    my $run_dir    = File::Spec->rel2abs($self->{run_dir});
    for my $stream (@{$plan->{metric_streams} || []}) {
        my $guest   = $self->_guest_for($stream->{actor_id});
        my $path    = File::Spec->catfile($run_dir, $stream->{path});
        my $content = $guest->read_file($path);
        if (!(defined $content && length $content)) {
            next;
        }
        _store_local_copy($guest, $path, $content);
        $aggregated .= $content;
        push @collected, $stream->{path};
    }
    if (!eval { $self->_pull_worker_logs; 1 }) {
        $self->_record_worker_event(status => 'worker_log_pull_failed', phase => 'collect');
    }

    if (@collected) {
        write_file(File::Spec->catfile($self->{run_dir}, 'metrics.jsonl'), $aggregated);
    }
    $self->_record_worker_event(
        status            => 'collected',
        phase             => 'collect',
        streams_collected => \@collected,
    );

    return 1;
}

sub _store_local_copy {
    my ($guest, $path, $content) = @_;

    if ($guest->transport eq 'exec') {
        return 1;
    }
    make_path(dirname($path));
    write_file($path, $content);

    return 1;
}

sub _pull_worker_logs {
    my ($self) = @_;

    for my $actor_id (sort keys %{$self->{worker_log_files} || {}}) {
        my $guest = $self->_guest_for($actor_id);
        if ($guest->transport eq 'exec') {
            next;
        }
        for my $path (@{$self->{worker_log_files}{$actor_id}}) {
            my $content = $guest->read_file($path);
            if (!defined $content) {
                next;
            }
            _store_local_copy($guest, $path, $content);
        }
    }

    return 1;
}

sub _record_worker_event {
    my ($self, %args) = @_;

    $self->{ledger}->append_runner_event(
        {
            runner     => $self->name,
            phase      => delete $args{phase} || 'observe',
            event_kind => 'worker',
            %args,
        }
    );

    return 1;
}

1;

=head1 NAME

Overnet::Burner::Runner::RexLocalWorkers::Evidence - private worker evidence collection

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  # Consumed privately by Overnet::Burner::Runner::RexLocalWorkers.

=head1 DESCRIPTION

Records clock observations, collects metric streams and logs, and records
worker events. Collection finishes before owned guests are destroyed.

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
