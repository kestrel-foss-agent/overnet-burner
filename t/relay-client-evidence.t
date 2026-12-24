use strictures 2;
use English qw(-no_match_vars);
use Test2::Mock;
use Test2::V0;

use Overnet::Burner::Workflow::RelayClient;

# Boundary tests complement (do not replace) the process-level rehearsal.
my $key      = Overnet::Burner::Worker->derive_key('test', 'reader');
my $expected = $key->create_event(kind => 1, content => 'expected', tags => []);
my $other    = $key->create_event(kind => 1, content => 'other',    tags => []);
my $state    = {expected => $expected, url => 'unused', control => 'none', generation => 2, dir => 'test'};
my $mock     = Test2::Mock->new(class => 'Net::Nostr::Client');
my (%handlers, $feed);
$mock->override(connect    => sub { return 1; });
$mock->override(disconnect => sub { return 1; });
$mock->override(close      => sub { return 1; });
$mock->override(on         => sub { my (undef, $name, $cb) = @_; $handlers{$name} = $cb; return; });
$mock->override(subscribe  => sub { my (undef, $sid) = @_; $feed->($sid); return; });
$feed = sub {
    my ($sid) = @_;
    $handlers{event}->('unrelated', $expected);
    $handlers{eose}->('unrelated');
    $handlers{event}->($sid, $other);
    $handlers{eose}->($sid);
    $handlers{event}->($sid, $expected);
    $handlers{eose}->($sid);
};
is Overnet::Burner::Workflow::RelayClient::read_record($state), {pass => 0, exact_match => 0, eose => 1},
    'wrong subscription, wrong ID and delivery AFTER first matching EOSE cannot establish recovery';
$feed = sub {
    my ($sid) = @_;
    $handlers{event}->($sid, $expected);
    die "lost observer before EOSE\n";
};
is scalar Overnet::Burner::Workflow::RelayClient::read_record($state), undef,
    'even a matching delivery does not complete a stored query without EOSE';
$feed = sub { my ($sid) = @_; $handlers{eose}->($sid); };
$mock->override(close => sub { die "CLOSE rejected after EOSE\n"; });
is Overnet::Burner::Workflow::RelayClient::read_record($state), {pass => 0, eose => 1, exact_match => 0},
    'empty EOSE is still an observed failure when subscription teardown fails';
$feed = sub { my ($sid) = @_; $handlers{event}->($sid, $expected); $handlers{eose}->($sid); };
$mock->override(disconnect => sub { die "close failed\n" });
is Overnet::Burner::Workflow::RelayClient::read_record($state), {pass => 1, eose => 1, exact_match => 1},
    'completed positive readback also survives reader teardown errors';
$mock->override(
    publish => sub {
        my (undef, $event) = @_;
        $handlers{ok}->('other-id', 1);
        $handlers{ok}->($event->id, 0);
        $handlers{ok}->($event->id, 1);
    }
);
$mock->override(disconnect => sub { return 1; });
is Overnet::Burner::Workflow::RelayClient::publish_record($state), {pass => 0, accepted => 0, writer_closed => 1},
    'an explicit refusal is different from an absent acknowledgement';
$mock->override(disconnect => sub { die "close failed\n"; });
is scalar Overnet::Burner::Workflow::RelayClient::publish_record($state), undef,
    'no proof of a stopped writer when close fails';

$mock->override(
    connect => sub {
        kill 'ALRM', $PROCESS_ID;
        return 1;
    }
);
is scalar Overnet::Burner::Workflow::RelayClient::read_record($state), undef,
    'client deadline interrupts connection and is not a negative observation';

done_testing;
