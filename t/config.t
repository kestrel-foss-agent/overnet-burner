use strictures 2;

use File::Temp qw(tempdir);
use FindBin;
use JSON ();
use Test2::V0;

use lib "$FindBin::Bin/../lib";

use Overnet::Burner::Config;

my $repo          = "$FindBin::Bin/..";
my $scenario_path = "$repo/scenarios/single-relay-baseline.yml";

my $scenario = Overnet::Burner::Config->load_file($scenario_path);

is $scenario->{run}{name},                         'single-relay-baseline', 'loads scenario name';
is $scenario->{topology}{relays}{count},           1,                       'loads relay count';
is $scenario->{topology}{relays}{provider},        'generic-relay',         'loads provider name';
is $scenario->{workload}{publish_rate_per_second}, 10,                      'loads workload rate';

my $normalized_a = Overnet::Burner::Config->normalized_json($scenario);
my $normalized_b = Overnet::Burner::Config->normalized_json(Overnet::Burner::Config->load_file($scenario_path),);

is $normalized_a, $normalized_b, 'normalized config is deterministic';

my $decoded = JSON::decode_json($normalized_a);
is $decoded->{run}{seed},                  12345,           'normalized config keeps seed';
is $decoded->{topology}{relays}{provider}, 'generic-relay', 'normalized config keeps provider';

my $tmp                = tempdir(CLEANUP => 1);
my $standard_yaml_path = "$tmp/standard-yaml.yml";

open my $standard_fh, '>', $standard_yaml_path
    or die "open $standard_yaml_path: $!";
print {$standard_fh} <<'YAML';
---
run:
  name: standard-yaml
  duration: 60
  seed: 12345 # deterministic scenario seed
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
YAML
close $standard_fh or die "close $standard_yaml_path: $!";

my $standard_yaml = Overnet::Burner::Config->load_file($standard_yaml_path);
is $standard_yaml->{run}{seed},                       12345, 'loads standard YAML document markers and comments';
is $standard_yaml->{workload}{query_rate_per_second}, 1,     'workload query rate defaults to one per second';
is $scenario->{workload}{query_rate_per_second},      1,     'baseline scenario gets the default query rate';
is $standard_yaml->{workload}{object_reads}, {rate_per_second => 1, objects => []},
    'workload object reads default to one per second over no objects';
is $scenario->{workload}{object_reads}{objects},
    [
    {
        type   => 'chat.channel',
        id     => 'irc:local:#overnet',
        author => '4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa'
    }
    ],
    'baseline scenario keeps its object read references';

my $invalid_path = "$tmp/invalid.yml";

open my $fh, '>', $invalid_path or die "open $invalid_path: $!";
print {$fh} <<'YAML';
run:
  name: broken
  duration: 60
topology:
  relays:
    count: 1
workload:
  publish_rate_per_second: 1
YAML
close $fh or die "close $invalid_path: $!";

eval { Overnet::Burner::Config->load_file($invalid_path) };
like $@, qr/missing\ required\ field:\ run\.seed/mx, 'invalid scenario fails validation';

for my $case (
    [
        'root sequence',
        <<'YAML',
- run
- topology
YAML
        qr/root\ must\ be\ a\ mapping/mx,
    ],
    [
        'run sequence',
        <<'YAML',
run: []
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
YAML
        qr/run\ must\ be\ a\ mapping/mx,
    ],
    [
        'topology sequence',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology: []
workload:
  publish_rate_per_second: 1
YAML
        qr/topology\ must\ be\ a\ mapping/mx,
    ],
    [
        'workload sequence',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload: []
YAML
        qr/workload\ must\ be\ a\ mapping/mx,
    ],
    [
        'thresholds sequence',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
thresholds: []
YAML
        qr/thresholds\ must\ be\ a\ mapping/mx,
    ],
    [
        'object reads sequence',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
  object_reads: []
YAML
        qr/workload\.object_reads\ must\ be\ a\ mapping/mx,
    ],
    [
        'chaos scalar entry',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - 5
YAML
        qr/chaos\[0\]\ must\ be\ a\ mapping/mx,
    ],
    [
        'negative query rate',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
  query_rate_per_second: -1
YAML
        qr/workload\.query_rate_per_second\ must\ be\ a\ non-negative\ number/mx,
    ],
    [
        'negative object read rate',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
  object_reads:
    rate_per_second: -1
YAML
        qr/workload\.object_reads\.rate_per_second\ must\ be\ a\ non-negative\ number/mx,
    ],
    [
        'object read reference without id',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
  object_reads:
    objects:
      - type: chat.channel
        author: "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
YAML
        qr/workload\.object_reads\.objects\[0\]\.id\ must\ be\ a\ non-empty\ string/mx,
    ],
    [
        'chaos hook with unknown action',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - at: 10
    action: melt
    target: relay:1
YAML
        qr/chaos\[0\]\.action\ must\ be\ one\ of\ restart,\ start,\ stop,\ net-delay,\ net-loss,\ partition,\ heal/mx,
    ],
    [
        'chaos net action without bridge-networked container workers',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - at: 10
    action: net-delay
    target: worker-guest:1
    delay_ms: 100
YAML
        qr/chaos\[0\]\.action\ net-delay\ requires\ container-provisioned\ workers\ on\ a\ bridge\ network/mx,
    ],
    [
        'chaos net action with a relay target',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    count: 2
    network: bridge
chaos:
  - at: 10
    action: net-delay
    target: relay:1
    delay_ms: 100
YAML
        qr/chaos\[0\]\.target\ must\ name\ a\ provisioned\ worker\ guest\ as\ worker-guest:<ordinal>/mx,
    ],
    [
        'chaos net action targeting a guest beyond the count',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    count: 2
    network: bridge
chaos:
  - at: 10
    action: partition
    target: worker-guest:9
YAML
        qr/chaos\[0\]\.target\ must\ name\ a\ provisioned\ worker\ guest\ \(worker-guest:9\ of\ 2\)/mx,
    ],
    [
        'chaos net-delay without delay_ms',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
chaos:
  - at: 10
    action: net-delay
    target: worker-guest:1
YAML
        qr/chaos\[0\]\.delay_ms\ must\ be\ a\ positive\ integer/mx,
    ],
    [
        'chaos net-delay with a bad jitter',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
chaos:
  - at: 10
    action: net-delay
    target: worker-guest:1
    delay_ms: 100
    jitter_ms: fuzzy
YAML
        qr/chaos\[0\]\.jitter_ms\ must\ be\ a\ positive\ integer/mx,
    ],
    [
        'chaos net-loss with a bad loss percentage',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
chaos:
  - at: 10
    action: net-loss
    target: worker-guest:1
    loss_percent: 0
YAML
        qr/chaos\[0\]\.loss_percent\ must\ be\ a\ number\ greater\ than\ 0\ and\ at\ most\ 100/mx,
    ],
    [
        'chaos net action with an unknown parameter',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
chaos:
  - at: 10
    action: partition
    target: worker-guest:1
    peers:
      - worker-guest:2
YAML
        qr/chaos\[0\]\.peers\ is\ not\ a\ parameter\ of\ partition/mx,
    ],
    [
        'chaos net action with a malformed provision count',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
    count: many
chaos:
  - at: 10
    action: partition
    target: worker-guest:1
YAML
        qr/provision\.workers\.count\ must\ be\ an\ integer/mx,
    ],
    [
        'chaos lifecycle action with a guest target',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: w:1
    network: bridge
chaos:
  - at: 10
    action: restart
    target: worker-guest:1
YAML
        qr/chaos\[0\]\.target\ must\ name\ a\ configured\ relay\ as\ relay:<ordinal>/mx,
    ],
    [
        'chaos hook scheduled past the run duration',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - at: 60
    action: restart
    target: relay:1
YAML
        qr/chaos\[0\]\.at\ must\ be\ inside\ the\ run\ duration/mx,
    ],
    [
        'chaos hook targeting a relay that does not exist',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - at: 10
    action: restart
    target: relay:2
YAML
        qr/chaos\[0\]\.target\ must\ name\ a\ configured\ relay/mx,
    ],
    [
        'chaos hook with a malformed target',
        <<'YAML',
run:
  name: broken
  duration: 60
  seed: 12345
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
chaos:
  - at: 10
    action: restart
    target: relay-001
YAML
        qr/chaos\[0\]\.target\ must\ name\ a\ configured\ relay\ as\ relay:<ordinal>/mx,
    ],
) {
    my ($name, $yaml, $pattern) = @{$case};
    my $path = "$tmp/non-mapping-$name.yml";
    $path =~ s/\ /-/gmx;

    _write_yaml($path, $yaml);
    eval { Overnet::Burner::Config->load_file($path) };
    like $@, $pattern, "$name reports a clean mapping error";
}

subtest 'workload phases load and validate' => sub {
    my $valid = "$tmp/phases-valid.yml";
    _write_yaml($valid, <<'YAML');
run:
  name: phases-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 10
  warmup:
    duration: 10
    publish_rate_per_second: 2
  cooldown:
    duration: 5
    publish_rate_per_second: 0
chaos:
  - at: 65
    action: restart
    target: relay:1
YAML
    my $config = Overnet::Burner::Config->load_file($valid);
    is $config->{workload}{warmup}{duration},   10, 'warmup loads';
    is $config->{workload}{cooldown}{duration}, 5,  'cooldown loads';

    my @rejections = (
        [
            'warmup without duration',
            "warmup:\n    publish_rate_per_second: 2",
            qr/missing\ required\ field:\ workload\.warmup\.duration/mx,
        ],
        [
            'negative warmup rate',
            "warmup:\n    duration: 10\n    publish_rate_per_second: -1",
            qr/workload\.warmup\.publish_rate_per_second\ must\ be\ a\ non-negative\ number/mx,
        ],
        ['cooldown as a sequence', 'cooldown: []', qr/workload\.cooldown\ must\ be\ a\ mapping/mx,],
    );
    for my $case (@rejections) {
        my ($name, $phase_yaml, $pattern) = @{$case};
        my $path = "$tmp/phases-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
run:
  name: phases-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 10
  $phase_yaml
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }

    my $chaos_past_total = "$tmp/phases-chaos-late.yml";
    _write_yaml($chaos_past_total, <<'YAML');
run:
  name: phases-chaos-late
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 10
  warmup:
    duration: 10
chaos:
  - at: 70
    action: restart
    target: relay:1
YAML
    eval { Overnet::Burner::Config->load_file($chaos_past_total) };
    like $@, qr/chaos\[0\]\.at\ must\ be\ inside\ the\ run\ duration\ \(0\ <=\ at\ <\ 70\)/mx,
        'chaos offsets are validated against the total workload window';
};

subtest 'abuse topology roles and workload configuration validate' => sub {
    my $valid = "$tmp/abuse-valid.yml";
    _write_yaml($valid, <<'YAML');
run:
  name: abuse-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 2
  flooders:
    count: 2
  malformed_publishers:
    count: 1
  replayers:
    count: 1
  subscription_abusers:
    count: 1
  sybils:
    count: 1
  connection_floods:
    count: 1
  provenance_forgers:
    count: 1
workload:
  publish_rate_per_second: 5
  abuse:
    flooder:
      publish_rate_per_second: 5000
    malformed_publisher:
      publish_rate_per_second: 10
    subscription_abuser:
      publish_rate_per_second: 40
    sybil:
      publish_rate_per_second: 30
    connection_flood:
      publish_rate_per_second: 40
    provenance_forger:
      publish_rate_per_second: 20
YAML
    my $config = Overnet::Burner::Config->load_file($valid);
    is $config->{topology}{flooders}{count},                         2,    'flooder count loads';
    is $config->{topology}{malformed_publishers}{count},             1,    'malformed publisher count loads';
    is $config->{topology}{replayers}{count},                        1,    'replayer count loads';
    is $config->{topology}{subscription_abusers}{count},             1,    'subscription abuser count loads';
    is $config->{topology}{sybils}{count},                           1,    'sybil count loads';
    is $config->{topology}{connection_floods}{count},                1,    'connection flood count loads';
    is $config->{topology}{provenance_forgers}{count},               1,    'provenance forger count loads';
    is $config->{workload}{abuse}{flooder}{publish_rate_per_second}, 5000, 'abuse rates are preserved';
    is $config->{workload}{abuse}{provenance_forger}{publish_rate_per_second}, 20,
        'provenance forger rate is preserved';

    my $default = Overnet::Burner::Config->load_file($scenario_path);
    is $default->{topology}{flooders}{count}, 0, 'abuse roles default to zero';
    is $default->{workload}{abuse}, {}, 'workload abuse defaults to an empty mapping';

    my @rejections = (
        [
            'negative abuse rate',
"  flooders:\n    count: 1\nworkload:\n  publish_rate_per_second: 1\n  abuse:\n    flooder:\n      publish_rate_per_second: -1",
            qr/workload\.abuse\.flooder\.publish_rate_per_second\ must\ be\ a\ non-negative\ number/mx,
        ],
        [
            'unknown abuse role',
            "workload:\n  publish_rate_per_second: 1\n  abuse:\n    gremlin:\n      publish_rate_per_second: 5",
            qr/workload\.abuse\.gremlin\ is\ not\ a\ known\ abuse\ role/mx,
        ],
        [
            'abuse role not a mapping',
            "workload:\n  publish_rate_per_second: 1\n  abuse:\n    flooder: 5",
            qr/workload\.abuse\.flooder\ must\ be\ a\ mapping/mx,
        ],
    );

    for my $case (@rejections) {
        my ($name, $body, $pattern) = @{$case};
        my $path = "$tmp/abuse-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
run:
  name: abuse-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
$body
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }
};

subtest 'the shipped provenance abuse scenario loads and validates' => sub {
    my $config = Overnet::Burner::Config->load_file("$repo/scenarios/abuse-provenance.yml");
    is $config->{topology}{provenance_forgers}{count}, 2, 'the scenario declares provenance forgers';
    is $config->{workload}{abuse}{provenance_forger}{origin}, 'irc.libera.chat/#overnet',
        'the forged origin is preserved';
    is $config->{workload}{abuse}{provenance_forger}{authority_origin}, 'irc.libera.chat',
        'the authority origin scope is preserved';
    ok exists $config->{thresholds}{'forge_publish.defended_ratio'}, 'the scenario gates on the forge defense ratio';
};

subtest 'the shipped distributed scale scenario loads and validates' => sub {
    my $config = Overnet::Burner::Config->load_file("$repo/scenarios/distributed-scale.yml");
    is $config->{provision}{workers}{how}, 'connect', 'the distributed scenario provisions workers over connect';
    is $config->{provision}{relays}{how},  'connect', 'the distributed scenario provisions relays over connect';
    is [map { $_->{address} } @{$config->{provision}{workers}{guests}}],
        ['load-1.example.net', 'load-2.example.net'],
        'workers spread across the declared host fleet';
    is [map { $_->{address} } @{$config->{provision}{relays}{guests}}], ['relay-1.example.net'],
        'the relay is provisioned on its own host';
    ok exists $config->{thresholds}{'subscription_fanout_p99_ms'}, 'the distributed scenario judges cross-host fanout';
};

subtest 'provision configuration validates' => sub {
    my $valid = "$tmp/provision-valid.yml";
    _write_yaml($valid, <<'YAML');
run:
  name: provision-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: connect
    guests:
      - address: load-1.example.net
        user: burner
        port: 2222
        key: /keys/burner
      - address: load-2.example.net
  relays:
    how: local
YAML
    my $config = Overnet::Burner::Config->load_file($valid);
    is $config->{provision}{workers}{how},              'connect', 'connect provisioning loads';
    is scalar @{$config->{provision}{workers}{guests}}, 2,         'connect guests load';
    is $config->{provision}{relays}{how},               'local',   'local provisioning loads';

    my $default = Overnet::Burner::Config->load_file($scenario_path);
    is $default->{provision}{workers}{how}, 'local', 'omitting provision means local for every group';
    is $default->{provision}{relays}{how},  'local', 'omitting provision means local for relays too';

    my $relay_connect = "$tmp/provision-relay-connect.yml";
    _write_yaml($relay_connect, <<'YAML');
run:
  name: provision-relay-connect
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
    endpoints:
      - ws://relay-1.example.net:7000
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  relays:
    how: connect
    guests:
      - address: relay-1.example.net
        user: burner
YAML
    my $relay_connect_config = Overnet::Burner::Config->load_file($relay_connect);
    is $relay_connect_config->{provision}{relays}{how}, 'connect', 'relays may be provisioned over connect';
    is $relay_connect_config->{provision}{relays}{guests}[0]{address}, 'relay-1.example.net',
        'relay connect guests load';

    my $container = "$tmp/provision-container.yml";
    _write_yaml($container, <<'YAML');
run:
  name: provision-container
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: ghcr.io/example/worker:latest
YAML
    my $container_config = Overnet::Burner::Config->load_file($container);
    is $container_config->{provision}{workers}{engine},  'auto', 'container engine defaults to auto';
    is $container_config->{provision}{workers}{count},   1,      'container count defaults to one';
    is $container_config->{provision}{workers}{network}, 'host', 'worker containers default to host networking';

    my $bridge = "$tmp/provision-bridge.yml";
    _write_yaml($bridge, <<'YAML');
run:
  name: provision-bridge
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: ghcr.io/example/worker:latest
    network: bridge
YAML
    my $bridge_config = Overnet::Burner::Config->load_file($bridge);
    is $bridge_config->{provision}{workers}{network}, 'bridge', 'worker containers may opt into a bridge network';

    my $virtual = "$tmp/provision-virtual.yml";
    _write_yaml($virtual, <<'YAML');
run:
  name: provision-virtual
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: virtual
    image: /images/worker.qcow2
    hardware:
      memory: ">= 2 GiB"
      cpu:
        cores: ">= 2"
YAML
    my $virtual_config = Overnet::Burner::Config->load_file($virtual);
    is $virtual_config->{provision}{workers}{how},              'virtual',  'virtual provisioning loads for workers';
    is $virtual_config->{provision}{workers}{count},            1,          'virtual count defaults to one';
    is $virtual_config->{provision}{workers}{hardware}{memory}, '>= 2 GiB', 'hardware requirements are preserved';

    my $foreign_arch = "$tmp/provision-foreign-arch.yml";
    _write_yaml($foreign_arch, <<'YAML');
run:
  name: provision-foreign-arch
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: connect
    guests:
      - address: arm-box.example.net
    hardware:
      arch: never-built-arch
YAML
    my $foreign_config = Overnet::Burner::Config->load_file($foreign_arch);
    is $foreign_config->{provision}{workers}{hardware}{arch}, 'never-built-arch',
        'a connect group may truthfully declare a foreign guest architecture';

    my @rejections = (
        [
            'unknown group',
            "provision:\n  gateways:\n    how: local",
            qr/provision\ groups\ must\ be\ relays\ or\ workers/mx,
        ],
        [
            'unknown how',
            "provision:\n  workers:\n    how: teleport",
            qr/provision\.workers\.how\ must\ be\ one\ of\ connect,\ container,\ local,\ virtual/mx,
        ],
        [
            'relay virtual unimplemented',
            "provision:\n  relays:\n    how: virtual\n    image: r.qcow2",
            qr/provision\.relays\.how\ virtual\ is\ not\ implemented\ yet/mx,
        ],
        [
            'virtual without image',
            "provision:\n  workers:\n    how: virtual",
            qr/provision\.workers\.image\ is\ required\ for\ how:\ virtual/mx,
        ],
        [
            'virtual with a network key',
            "provision:\n  workers:\n    how: virtual\n    image: w.qcow2\n    network: bridge",
            qr/provision\.workers\.network\ is\ only\ valid\ for\ how:\ container/mx,
        ],
        [
            'virtual with an engine key',
            "provision:\n  workers:\n    how: virtual\n    image: w.qcow2\n    engine: podman",
            qr/provision\.workers\.engine\ is\ only\ valid\ for\ how:\ container/mx,
        ],
        [
            'container with a zero count',
            "provision:\n  workers:\n    how: container\n    image: w:1\n    count: 0",
            qr/provision\.workers\.count\ must\ be\ positive/mx,
        ],
        [
            'virtual with an unknown hardware key',
            "provision:\n  workers:\n    how: virtual\n    image: w.qcow2\n    hardware:\n      gpu: 1",
            qr/provision\.workers\.hardware\.gpu\ is\ not\ an\ implemented\ hardware\ requirement/mx,
        ],
        [
            'virtual with a reserved hardware group',
"provision:\n  workers:\n    how: virtual\n    image: w.qcow2\n    hardware:\n      and:\n        - memory: 1 GiB",
            qr/provision\.workers\.hardware\ and\/or\ groups\ are\ not\ implemented\ yet/mx,
        ],
        [
            'virtual with a foreign architecture',
            "provision:\n  workers:\n    how: virtual\n    image: w.qcow2\n    hardware:\n      arch: never-built-arch",
            qr/provision\.workers\.hardware\.arch\ never-built-arch\ does\ not\ match\ the\ host\ architecture/mx,
        ],
        [
            'connect without guests',
            "provision:\n  workers:\n    how: connect",
            qr/provision\.workers\.guests\ must\ list\ at\ least\ one\ guest/mx,
        ],
        [
            'guest without address',
            "provision:\n  workers:\n    how: connect\n    guests:\n      - user: burner",
            qr/provision\.workers\.guests\[0\]\.address\ must\ be\ a\ non-empty\ string/mx,
        ],
        [
            'local with guests',
            "provision:\n  workers:\n    how: local\n    guests:\n      - address: nope",
            qr/provision\.workers\.guests\ is\ only\ valid\ for\ how:\ connect/mx,
        ],
        [
            'container without image',
            "provision:\n  workers:\n    how: container",
            qr/provision\.workers\.image\ is\ required\ for\ how:\ container/mx,
        ],
        [
            'container with unknown engine',
            "provision:\n  workers:\n    how: container\n    image: w:1\n    engine: rocket",
            qr/provision\.workers\.engine\ must\ be\ one\ of\ auto,\ docker,\ podman/mx,
        ],
        [
            'container with an unknown network mode',
            "provision:\n  workers:\n    how: container\n    image: w:1\n    network: macvlan",
            qr/provision\.workers\.network\ macvlan\ is\ not\ implemented\ yet\ for\ container\ guests/mx,
        ],
        [
            'empty worker command',
            "provision:\n  workers:\n    how: local\n    worker: ''",
            qr/provision\.workers\.worker\ must\ be\ a\ non-empty\ string/mx,
        ],
    );

    for my $case (@rejections) {
        my ($name, $provision_yaml, $pattern) = @{$case};
        my $path = "$tmp/provision-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
run:
  name: provision-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
$provision_yaml
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }
};

subtest 'valid chaos hooks load' => sub {
    my $path = "$tmp/chaos-valid.yml";
    _write_yaml($path, <<'YAML');
run:
  name: chaos-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 2
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
chaos:
  - at: 10
    action: restart
    target: relay:2
  - at: 20
    action: stop
    target: relay:1
YAML
    my $config = Overnet::Burner::Config->load_file($path);
    is scalar @{$config->{chaos}},  2,         'chaos hooks load';
    is $config->{chaos}[0]{target}, 'relay:2', 'chaos target is preserved';

    my $net_path = "$tmp/chaos-net-valid.yml";
    _write_yaml($net_path, <<'YAML');
run:
  name: chaos-net-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
    how: container
    image: ghcr.io/example/worker:latest
    count: 2
    network: bridge
chaos:
  - at: 5
    action: net-delay
    target: worker-guest:1
    delay_ms: 100
    jitter_ms: 20
  - at: 10
    action: net-loss
    target: worker-guest:2
    loss_percent: 12.5
  - at: 15
    action: partition
    target: worker-guest:1
  - at: 20
    action: heal
    target: worker-guest:1
YAML
    my $net_config = Overnet::Burner::Config->load_file($net_path);
    is scalar @{$net_config->{chaos}},        4,    'all four network actions validate';
    is $net_config->{chaos}[0]{delay_ms},     100,  'net-delay parameters are preserved';
    is $net_config->{chaos}[1]{loss_percent}, 12.5, 'net-loss accepts fractional percentages';
};

subtest 'relay endpoints must be reachable from isolated worker guests' => sub {
    my $template = <<'YAML';
run:
  name: endpoint-reach
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
    endpoints:
      - __ENDPOINT__
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
provision:
  workers:
__PROVISION__
YAML

    my @cases = (
        [
            'bridge containers with a loopback endpoint', "    how: container\n    image: w:1\n    network: bridge",
            'ws://127.0.0.1:7001',                        1
        ],
        ['virtual guests with a localhost endpoint', "    how: virtual\n    image: w.qcow2", 'ws://localhost:7001', 1],
        [
            'bridge containers with a routable endpoint', "    how: container\n    image: w:1\n    network: bridge",
            'ws://192.0.2.10:7001',                       0
        ],
        [
            'host-network containers with a loopback endpoint', "    how: container\n    image: w:1",
            'ws://127.0.0.1:7001',                              0
        ],
    );

    for my $case (@cases) {
        my ($name, $provision, $endpoint, $rejected) = @{$case};
        my $path = "$tmp/endpoint-reach-$name.yml";
        $path =~ s/\ /-/gmx;
        my $yaml = $template;
        $yaml =~ s/__ENDPOINT__/$endpoint/mxs;
        $yaml =~ s/__PROVISION__/$provision/mxs;
        _write_yaml($path, $yaml);
        my $error;
        eval { Overnet::Burner::Config->load_file($path) } or $error = $@;

        if ($rejected) {
            like $error, qr/topology\.relays\.endpoints\[0\].*not\ reachable\ from\ the\ provisioned\ worker\ guests/mx,
                "$name is rejected";
        } else {
            is $error, undef, "$name loads";
        }
    }
};

subtest 'topology.relays.endpoints are validated when present' => sub {
    my $valid = "$tmp/relay-endpoints-valid.yml";
    _write_yaml($valid, <<'YAML');
run:
  name: endpoints-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 2
    provider: generic-relay
    endpoints:
      - ws://127.0.0.1:7001
      - ws://127.0.0.1:7002
  publishers:
    count: 1
  subscribers:
    count: 0
  query_readers:
    count: 0
  object_readers:
    count: 0
workload:
  publish_rate_per_second: 1
YAML
    my $config = Overnet::Burner::Config->load_file($valid);
    is $config->{topology}{relays}{endpoints}, ['ws://127.0.0.1:7001', 'ws://127.0.0.1:7002'], 'valid endpoints load';
    my $normalized = JSON::decode_json(Overnet::Burner::Config->normalized_json($config));
    is $normalized->{topology}{relays}{endpoints}, ['ws://127.0.0.1:7001', 'ws://127.0.0.1:7002'],
        'normalized config preserves endpoints';

    my @rejections = (
        ['non-array',     "endpoints: ws://one",        qr/topology\.relays\.endpoints\ must\ be\ an\ array/mx],
        ['empty-entry',   "endpoints:\n      - ''",     qr/endpoints\[0\]\ must\ be\ a\ non-empty\ string/mx],
        ['mapping-entry', "endpoints:\n      - {u: x}", qr/endpoints\[0\]\ must\ be\ a\ non-empty\ string/mx],
    );
    for my $case (@rejections) {
        my ($name, $endpoints_yaml, $pattern) = @{$case};
        my $path = "$tmp/relay-endpoints-$name.yml";
        _write_yaml($path, <<"YAML");
run:
  name: endpoints-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
    $endpoints_yaml
  publishers:
    count: 1
  subscribers:
    count: 0
  query_readers:
    count: 0
  object_readers:
    count: 0
workload:
  publish_rate_per_second: 1
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name endpoints are rejected";
    }

    my $mismatch = "$tmp/relay-endpoints-mismatch.yml";
    _write_yaml($mismatch, <<'YAML');
run:
  name: endpoints-mismatch
  duration: 60
  seed: 1
topology:
  relays:
    count: 2
    provider: generic-relay
    endpoints:
      - ws://127.0.0.1:7001
  publishers:
    count: 1
  subscribers:
    count: 0
  query_readers:
    count: 0
  object_readers:
    count: 0
workload:
  publish_rate_per_second: 1
YAML
    eval { Overnet::Burner::Config->load_file($mismatch) };
    like $@, qr/one\ endpoint\ per\ relay/mx, 'endpoint count must match relay count';
};

subtest 'reader worker topology requires matching workload configuration' => sub {
    my $valid = "$tmp/reader-workload-valid.yml";
    _write_yaml($valid, <<'YAML');
run:
  name: reader-workload-valid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  subscribers:
    count: 2
  query_readers:
    count: 1
  object_readers:
    count: 1
workload:
  publish_rate_per_second: 1
  subscription_filters:
    - kinds: [7800]
  query_filters:
    - kinds: [7800]
  object_reads:
    objects:
      - type: chat.channel
        author: "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
        id: irc:local:#overnet
YAML
    my $config = Overnet::Burner::Config->load_file($valid);
    is $config->{topology}{subscribers}{count}, 2, 'reader topology with matching workload loads';

    my $zero_counts = "$tmp/reader-workload-zero.yml";
    _write_yaml($zero_counts, <<'YAML');
run:
  name: reader-workload-zero
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
  publishers:
    count: 1
workload:
  publish_rate_per_second: 1
YAML
    my $zero_config = Overnet::Burner::Config->load_file($zero_counts);
    is $zero_config->{topology}{subscribers}{count}, 0, 'a scenario with no reader workers needs no reader workload';

    my @rejections = (
        [
            'subscribers without subscription filters',
            "  subscribers:\n    count: 2\nworkload:\n  publish_rate_per_second: 1",
            qr/topology\.subscribers\.count\ is\ 2\ but\ workload\.subscription_filters\ is\ empty/mx,
        ],
        [
            'subscribers with empty subscription filters',
            "  subscribers:\n    count: 1\nworkload:\n  publish_rate_per_second: 1\n  subscription_filters: []",
            qr/topology\.subscribers\.count\ is\ 1\ but\ workload\.subscription_filters\ is\ empty/mx,
        ],
        [
            'query readers without query filters',
            "  query_readers:\n    count: 3\nworkload:\n  publish_rate_per_second: 1",
            qr/topology\.query_readers\.count\ is\ 3\ but\ workload\.query_filters\ is\ empty/mx,
        ],
        [
            'object readers without object reads',
            "  object_readers:\n    count: 1\nworkload:\n  publish_rate_per_second: 1",
            qr/topology\.object_readers\.count\ is\ 1\ but\ workload\.object_reads\.objects\ is\ empty/mx,
        ],
    );

    for my $case (@rejections) {
        my ($name, $body, $pattern) = @{$case};
        my $path = "$tmp/reader-workload-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
run:
  name: reader-workload-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
$body
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }
};

subtest 'provision blocks are validated' => sub {
    my @rejections = (
        [
            'container without an image',
            "provision:\n  workers:\n    how: container\n    count: 2\n    network: bridge",
            qr/provision\.workers\.image\ is\ required\ for\ how:\ container/mx,
        ],
        [
            'container with a bad managed_image',
"provision:\n  workers:\n    how: container\n    image: w:1\n    count: 2\n    network: bridge\n    managed_image: yes",
            qr/provision\.workers\.managed_image\ must\ be\ reference/mx,
        ],
        [
            'container with an unknown engine',
"provision:\n  workers:\n    how: container\n    image: w:1\n    count: 2\n    network: bridge\n    engine: hypervisor",
            qr/provision\.workers\.engine\ must\ be\ one\ of/mx,
        ],
        [
            'virtual without an image',
            "provision:\n  workers:\n    how: virtual\n    count: 2",
            qr/provision\.workers\.image\ is\ required\ for\ how:\ virtual/mx,
        ],
        [
            'virtual with a container-only field',
            "provision:\n  workers:\n    how: virtual\n    image: img\n    count: 1\n    network: bridge",
            qr/provision\.workers\.network\ is\ only\ valid\ for\ how:\ container/mx,
        ],
        [
            'connect guest without an address',
            "provision:\n  workers:\n    how: connect\n    guests:\n      - user: burner",
            qr/provision\.workers\.guests\[0\]\.address\ must\ be\ a\ non-empty/mx,
        ],
        [
            'connect guest with an empty user',
            "provision:\n  workers:\n    how: connect\n    guests:\n      - address: host-1\n        user: ''",
            qr/provision\.workers\.guests\[0\]\.user\ must\ be\ a\ non-empty/mx,
        ],
        [
            'connect guest with a bad port',
            "provision:\n  workers:\n    how: connect\n    guests:\n      - address: host-1\n        port: abc",
            qr/provision\.workers\.guests\[0\]\.port\ must\ be\ a\ positive\ integer/mx,
        ],
    );

    for my $case (@rejections) {
        my ($name, $body, $pattern) = @{$case};
        my $path = "$tmp/provision-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
run:
  name: provision-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
    provider: generic-relay
workload:
  publish_rate_per_second: 1
$body
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }
};

subtest 'managed environment engine and image are validated' => sub {
    my @rejections = (
        [
            'unknown engine',
            "environment:\n  kind: local-containers\n  engine: hypervisor",
            qr/environment\.engine\ must\ be\ one\ of/mx,
        ],
        [
            'empty image',
            "environment:\n  kind: local-containers\n  engine: docker\n  image: ''",
            qr/environment\.image\ must\ be\ a\ non-empty\ string/mx,
        ],
    );
    for my $case (@rejections) {
        my ($name, $body, $pattern) = @{$case};
        my $path = "$tmp/managed-$name.yml";
        $path =~ s/\ /-/gmx;
        _write_yaml($path, <<"YAML");
$body
run:
  name: managed-invalid
  duration: 60
  seed: 1
topology:
  relays:
    count: 1
workload:
  publish_rate_per_second: 1
YAML
        eval { Overnet::Burner::Config->load_file($path) };
        like $@, $pattern, "$name is rejected";
    }
};

subtest 'numeric validation anchors the whole value, not just a trailing line' => sub {

    # With ^...\z under /m, ^ matches at every line start, so a multi-line string
    # whose final line looks numeric ("junk\n123") would pass integer or number
    # validation with only that last line inspected. The anchors must pin the
    # entire value from absolute start to absolute end.
    my $base = Overnet::Burner::Config->load_file($scenario_path);

    my $seed_evil = {%{$base}, run => {%{$base->{run}}, seed => "9\n12345"}};
    like dies { Overnet::Burner::Config->validate($seed_evil) }, qr/run\.seed\ must\ be\ an\ integer/mx,
        'a multi-line seed whose last line is numeric is rejected';

    my $rate_evil = {%{$base}, workload => {%{$base->{workload}}, publish_rate_per_second => "junk\n1.5"}};
    like dies { Overnet::Burner::Config->validate($rate_evil) },
        qr/workload\.publish_rate_per_second\ must\ be\ a\ non-negative\ number/mx,
        'a multi-line number whose last line is numeric is rejected';
};

done_testing;

sub _write_yaml {
    my ($path, $yaml) = @_;

    open my $fh, '>', $path or die "open $path: $!";
    print {$fh} $yaml;
    close $fh or die "close $path: $!";
    return;
}
