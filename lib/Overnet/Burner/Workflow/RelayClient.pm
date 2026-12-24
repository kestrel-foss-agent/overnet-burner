package Overnet::Burner::Workflow::RelayClient;

use strictures 2;

use AnyEvent;
use Net::Nostr::Client;
use Net::Nostr::Filter;
use Overnet::Burner::Worker;
use Overnet::Burner::Util qw(json_text);

our $VERSION = '0.001';

my $CLIENT_DEADLINE_SECONDS = 8;
my $CLOSE_DEADLINE_SECONDS  = 2;

# A fresh single-endpoint client with no reconnection, local cache or fallback.
# Bound connect, I/O and disconnect; return no observation on transport failure.
sub _session {
    my ($s, $operation) = @_;
    my $client = Net::Nostr::Client->new;
    my $result;
    local $SIG{ALRM} = sub { die "relay client deadline\n" };
    my $ok = eval {
        alarm $CLIENT_DEADLINE_SECONDS;
        $client->connect($s->{url});
        $result = $operation->($client);
        1;
    };
    my $closed = eval { alarm $CLOSE_DEADLINE_SECONDS; $client->disconnect; 1; };
    alarm 0;
    if (!($ok && $closed)) {
        return;
    }
    return $result;
}

sub publish_record {
    my ($s)   = @_;
    my $key   = Overnet::Burner::Worker->derive_key("$s->{dir}", 'synthetic-writer');
    my $event = $key->create_event(
        kind    => 7800,
        content => json_text({provenance => {type => 'native'}, body => {text => 'synthetic relay recovery'}}),
        tags    => [
            ['overnet_v',   '0.1.0'],
            ['overnet_et',  'burner.publish'],
            ['overnet_ot',  'burner.workload'],
            ['overnet_oid', 'burner:recovery'],
            ['v',           '0.1.0'],
            ['t',           'burner.publish'],
            ['o',           'burner.workload'],
            ['d',           'burner:recovery'],
        ],
    );
    $s->{expected} = $event;
    my $ack = _session(
        $s,
        sub {
            my ($client) = @_;
            my $cv = AnyEvent->condvar;
            $client->on(
                ok => sub {
                    my ($id, $accepted) = @_;
                    if (!$cv->ready && $id eq $event->id) {
                        $cv->send($accepted ? 1 : 0);
                    }
                }
            );
            $client->publish($event);
            return $cv->recv;
        }
    );
    if (!defined $ack) {
        return;
    }
    return {pass => $ack, accepted => $ack, writer_closed => 1};
}

sub read_record {
    my ($s)      = @_;
    my $sid      = "recovery-$s->{generation}";
    my $event    = $s->{expected};
    my $expected = json_text($event->to_hash);
    my $match;
    _session(
        $s,
        sub {
            my ($client) = @_;
            my $cv       = AnyEvent->condvar;
            my $seen     = 0;
            $client->on(
                event => sub {
                    my ($sub, $candidate) = @_;
                    if (   $sub eq $sid
                        && !$cv->ready
                        && $candidate->id eq $event->id
                        && json_text($candidate->to_hash) eq $expected) {
                        $seen = 1;
                    }
                }
            );
            $client->on(
                eose => sub {
                    my ($sub) = @_;
                    if ($sub eq $sid && !$cv->ready) {

                        # Freeze the observation before best-effort reader teardown. A CLOSE
                        # error cannot turn an already observed empty query into no observation.
                        $match = $seen;
                        $cv->send(1);
                    }
                }
            );

            # Negative control: the healthy second-generation relay stays running.
            # Disconnect only the fresh observer before issuing its request.
            if ($s->{generation} == 2 && $s->{control} eq 'observer-unavailable') {
                return;
            }
            $client->subscribe($sid, Net::Nostr::Filter->new(ids => [$event->id]));
            $cv->recv;
            $client->close($sid);
            return 1;
        }
    );
    if (!defined $match) {
        return;
    }
    return {pass => $match, eose => 1, exact_match => $match};
}

1;

=head1 NAME

Overnet::Burner::Workflow::RelayClient - One-shot synthetic relay writer and stored-record reader

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $evidence = Overnet::Burner::Workflow::RelayClient::read_record($state);

=head1 DESCRIPTION

See F<docs/relay-restart.md> for the observation, control and cleanup contract.

=head1 SUBROUTINES/METHODS

=head2 publish_record

Publish one synthetic event and wait for its acknowledgement.

=head2 read_record

Read the exact event from a new client up to the stored-result boundary.

=head1 DIAGNOSTICS

No completed observation is returned when the bounded request fails.

=head1 CONFIGURATION AND ENVIRONMENT

The state contains only a run-owned endpoint and synthetic expected record.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

This workflow does not target external relay deployments.

=head1 BUGS AND LIMITATIONS

Readback is bounded by the first matching end-of-stored-events response.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
