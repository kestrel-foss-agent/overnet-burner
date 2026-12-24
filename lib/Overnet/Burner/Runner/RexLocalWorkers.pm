package Overnet::Burner::Runner::RexLocalWorkers;

use strictures 2;
use Moo;

extends 'Overnet::Burner::Runner::RexLocalProvider';
with qw(
    Overnet::Burner::Runner::RexLocalWorkers::GuestResources
    Overnet::Burner::Runner::RexLocalWorkers::WorkerProcesses
    Overnet::Burner::Runner::RexLocalWorkers::Evidence
);

use Carp           qw(croak);
use English        qw(-no_match_vars);
use File::Basename qw(dirname);
use File::Spec;
use Time::HiRes qw(sleep time);

use Overnet::Burner::ContainerEngine;
use Overnet::Burner::Guest::Container;
use Overnet::Burner::TopologyProvider;
use Overnet::Burner::Util qw(json_text read_json_file);

our $VERSION = '0.001';

has worker_command_default => (is => 'ro');

no Moo;

my %WORKER_ROLES = (
    publisher           => 1,
    control_publisher   => 1,
    channel_lifecycle   => 1,
    subscriber          => 1,
    query_reader        => 1,
    object_reader       => 1,
    observer            => 1,
    syncer              => 1,
    sync_bridge         => 1,
    flooder             => 1,
    malformed_publisher => 1,
    replayer            => 1,
    subscription_abuser => 1,
    sybil               => 1,
    connection_flood    => 1,
    provenance_forger   => 1,
);
my @LAUNCH_WAVES = (
    [qw(subscriber query_reader object_reader observer syncer sync_bridge)],
    [
        qw(publisher control_publisher channel_lifecycle flooder malformed_publisher replayer subscription_abuser sybil connection_flood provenance_forger)
    ],
);
my %NETEM_ACTIONS = ('net-delay' => 1, 'net-loss' => 1);
my %NET_ACTIONS   = (%NETEM_ACTIONS, partition => 1, heal => 1);

my $EXIT_GRACE_SECONDS = 15;

sub prepare {
    my ($self) = @_;

    $self->SUPER::prepare;
    $self->{worker_results}   = [];
    $self->{worker_pids}      = {};
    $self->{worker_log_files} = {};
    $self->{chaos_results}    = [];
    $self->{guest_net_state}  = {};
    $self->_provision_worker_guests;
    $self->_provision_relay_guests;
    $self->_capture_guest_clocks;

    return 1;
}

sub _relay_guest_for {
    my ($self, $actor_id) = @_;

    if (defined $actor_id && ref $self->{relay_actor_guests} eq 'HASH' && $self->{relay_actor_guests}{$actor_id}) {
        return $self->{relay_actor_guests}{$actor_id};
    }

    return $self->SUPER::_relay_guest_for($actor_id);
}

sub _container_guests {
    my ($self, $workers, $chaos) = @_;

    my $engine   = Overnet::Burner::ContainerEngine->detect(engine => $workers->{engine} || 'auto');
    my $manifest = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
    my $run_id   = $manifest->{run_id};
    $self->{worker_engine} = $engine;

    my $network = $self->_container_network($engine, $workers->{network} || 'host');
    my $image   = $self->_container_image($engine, $workers);
    my @cap_add = (grep { $NETEM_ACTIONS{$_->{action} || q{}} } @{$chaos}) ? ('NET_ADMIN') : ();

    for my $ordinal (1 .. ($workers->{count} || 1)) {
        my $guest_name = sprintf 'worker-guest-%03d', $ordinal;
        my $container  = "burner-$run_id-$guest_name";

        # Registered before the engine call: `run -d` can create the container
        # and still fail to start it, and only a registered guest is destroyed
        # by failure cleanup.
        push @{$self->{worker_guests}},
            Overnet::Burner::Guest::Container->new(
            name      => $guest_name,
            role      => 'workers',
            engine    => $engine,
            container => $container,
            image     => $image,
            cap_add   => \@cap_add,
            );
        $self->_progress_event(
            action => 'launch_guest',
            target => 'workers',
            method => 'container',
            guest  => $guest_name,
            status => 'started',
        );
        $engine->run_detached(
            name    => $container,
            image   => $image,
            network => $network,
            @cap_add ? (cap_add => \@cap_add) : (),
            command => ['sleep', 'infinity'],
        );
        $self->_progress_event(
            action => 'launch_guest',
            target => 'workers',
            method => 'container',
            guest  => $guest_name,
            status => 'completed',
        );
    }

    return 1;
}

sub teardown_on_signal {
    my ($self) = @_;

    if ($self->{relay_recovery}) {
        Overnet::Burner::Workflow::RelayRestart->cleanup($self->{relay_recovery});
    }

    # Called from a signal handler: TERM/KILL and reap every worker process still
    # running, then destroy every constructed guest, so a Ctrl-C or kill leaves no
    # orphaned worker, container, virtual machine, or per-run network. Reaping the
    # workers first also stops load generators for the local/exec transport, whose
    # guest destroy is a no-op. Both steps are best-effort and idempotent, so an
    # orderly teardown that already drained the workers makes this a quiet no-op.
    # Connect guests are operator-owned and their destroy is a no-op by design.
    $self->_terminate_remaining_workers;
    $self->_destroy_constructed_guests;

    return 1;
}

sub cleanup_after_lifecycle_failure {
    my ($self, %args) = @_;

    # Stop and reap any worker still running from the failed run before anything
    # else, so a launch/readiness/chaos failure mid-observe cannot orphan local
    # load generators.
    $self->_terminate_remaining_workers;

    if (!eval { $self->_pull_worker_logs; 1 }) {
        $self->_record_worker_event(status => 'worker_log_pull_failed', phase => 'cleanup');
    }

    my $ok = eval {
        $self->SUPER::cleanup_after_lifecycle_failure(%args);
        1;
    };
    my $error = $EVAL_ERROR;
    $self->_destroy_constructed_guests;
    if (!$ok) {
        croak $error;
    }

    return 1;
}

sub observe {
    my ($self) = @_;

    $self->SUPER::observe;

    if (exists $self->{plan}{live_workflow}) {
        require Overnet::Burner::Workflow::RelayRestart;
        my $manifest = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
        $self->{relay_recovery} = {
            run_dir => $self->{run_dir},
            guest   => $self->_relay_guest_for('relay-001'),
            control => $self->{plan}{control},
            origin  => $manifest->{relay_proof},
            run_id  => $manifest->{run_id},
        };
        return Overnet::Burner::Workflow::RelayRestart->run($self->{relay_recovery});
    }
    my $chaos_hooks = $self->_resolve_chaos_hooks;

    my @actors = $self->_worker_actors;
    my %by_role;
    for my $actor (@actors) {
        if (!$WORKER_ROLES{$actor->{role}}) {
            $self->_record_worker_event(
                actor_id => $actor->{id},
                role     => $actor->{role},
                status   => 'skipped_no_worker',
            );
            next;
        }
        push @{$by_role{$actor->{role}}}, $actor;
    }

    my @launchable = map { @{$by_role{$_} || []} } map { @{$_} } @LAUNCH_WAVES;
    if (!@launchable && !@{$chaos_hooks}) {
        return 1;
    }

    if (@launchable) {
        my $endpoints = $self->_relay_endpoints;
        if (!@{$endpoints}) {
            croak "topology.relays.endpoints is required to launch workers\n";
        }

        $self->_verify_worker_command_resolves(\@launchable);

        for my $wave (@LAUNCH_WAVES) {
            my @wave_actors = map { @{$by_role{$_} || []} } @{$wave};
            for my $actor (@wave_actors) {
                $self->_launch_worker(actor => $actor, endpoints => $endpoints);
            }
            $self->_await_wave_ready(\@wave_actors);
        }
    }

    $self->_await_worker_exits($chaos_hooks);

    return 1;
}

sub collect {
    my ($self) = @_;

    $self->SUPER::collect;
    $self->_collect_worker_evidence;
    $self->_destroy_constructed_guests;

    return 1;
}

sub summary_fields {
    my ($self) = @_;

    return (
        $self->SUPER::summary_fields,
        worker_results => $self->{worker_results} || [],
        chaos_results  => $self->{chaos_results}  || [],
    );
}

sub _worker_actors {
    my ($self) = @_;

    my $plan = $self->{plan};
    return
        map { @{$plan->{$_} || []} }
        qw(subscribers query_readers object_readers observers syncers sync_bridges publishers control_publishers channel_lifecycles
        flooders malformed_publishers replayers subscription_abusers sybils connection_floods provenance_forgers);
}

sub _total_duration_seconds {
    my ($self) = @_;

    my $run = $self->{plan}{run} || {};

    return $run->{total_duration_seconds} // $run->{duration_seconds};
}

sub _assigned_relays {
    my ($endpoints, $ordinal) = @_;

    my $rotation = (($ordinal || 1) - 1) % @{$endpoints};

    return [@{$endpoints}[$rotation .. $#{$endpoints}], @{$endpoints}[0 .. $rotation - 1]];
}

sub _relay_endpoints {
    my ($self) = @_;

    my @endpoints =
        grep { defined && length } map { $_->{endpoint} } @{$self->{plan}{relays} || []};

    return \@endpoints;
}

sub _launch_worker {
    my ($self, %args) = @_;

    my $actor      = $args{actor};
    my $actor_id   = $actor->{id};
    my $guest      = $self->_guest_for($actor_id);
    my $manifest   = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
    my $run_dir    = File::Spec->rel2abs($self->{run_dir});
    my $worker_dir = File::Spec->catdir($run_dir, 'workers', $actor_id);
    my $logs_dir   = File::Spec->catdir($run_dir, 'logs',    'workers');
    my $stream_dir = dirname(File::Spec->catfile($run_dir, $actor->{metric_stream}));

    for my $dir ($worker_dir, $logs_dir, $stream_dir) {
        $guest->make_path($dir);
    }

    my @phases;
    for my $plan_phase (@{$self->{plan}{workload}{phases} || []}) {
        my %phase = %{$plan_phase};
        delete $phase{actor_seeds};
        push @phases, \%phase;
    }
    my ($main_phase) = grep { $_->{name} eq 'main' } @phases;

    my $input = {
        input_version    => 1,
        run_id           => $manifest->{run_id},
        run_dir          => $run_dir,
        worker_id        => $actor_id,
        role             => $actor->{role},
        seed             => $actor->{seed},
        duration_seconds => $self->_total_duration_seconds,
        metric_stream    => $actor->{metric_stream},
        ready_file       => File::Spec->catfile('workers', $actor_id, 'ready'),
        endpoints        => {relays => _assigned_relays($args{endpoints}, $actor->{ordinal})},
        workload         => $main_phase || $phases[0] || {},
        @phases ? (phases => \@phases) : (),
    };
    my $input_path = File::Spec->catfile($worker_dir, 'input.json');
    $guest->write_file($input_path, json_text($input));

    my $command = $self->_worker_command($guest);
    my $stdout  = File::Spec->catfile($logs_dir, "$actor_id.stdout");
    my $stderr  = File::Spec->catfile($logs_dir, "$actor_id.stderr");
    $self->{worker_log_files}{$actor_id} = [$stdout, $stderr];

    $self->{worker_pids}{$actor_id} = $guest->launch(
        command => $command,
        env     => {OVERNET_BURNER_WORKER_INPUT => $input_path},
        stdout  => $stdout,
        stderr  => $stderr,
    );
    $self->_record_worker_event(
        actor_id => $actor_id,
        role     => $actor->{role},
        status   => 'launched',
        command  => $command,
        guest    => $guest->name,
    );

    return 1;
}

sub _worker_command {
    my ($self, $guest) = @_;

    return $self->{worker_command} || $ENV{OVERNET_BURNER_WORKER} || _default_worker_command($self, $guest);
}

sub _default_worker_command {
    my ($self, $guest) = @_;

    if ($guest && $guest->transport eq 'exec' && defined $self->worker_command_default) {
        return $self->worker_command_default;
    }

    return 'overnet-burner worker';
}

sub _verify_worker_command_resolves {
    my ($self, $launchable) = @_;

    # Only the local exec transport resolves the worker command in an
    # environment we can cheaply and reliably pre-flight the same way a launch
    # would (/bin/sh -c). Remote, container, and virtual guests resolve it in a
    # foreign filesystem where a probe is both less dependable and less needed:
    # those operators point provision.workers.worker at an absolute path, a
    # baked-in image command, or an installed binary. Catching the common
    # uninstalled-checkout mistake here turns a cryptic launch-time
    # "not found" into an actionable error before a whole wave is launched.
    my %checked;
    for my $actor (@{$launchable}) {
        my $guest = $self->_guest_for($actor->{id});
        if ($guest->transport ne 'exec' || $checked{$guest->name}++) {
            next;
        }

        my $command = $self->_worker_command($guest);
        my $program = _command_program($command);
        if (!(defined $program && length $program)) {
            next;
        }

        my $outcome = $guest->run_command(command => 'command -v ' . _shell_quote($program));
        if (ref $outcome eq 'HASH' && ($outcome->{exit_code} // -1) == 0) {
            next;
        }

        croak "worker command \"$program\" was not found on guest "
            . $guest->name . ".\n"
            . "Install overnet-burner so 'overnet-burner worker' is on PATH, or point the\n"
            . "OVERNET_BURNER_WORKER environment variable or provision.workers.worker at a\n"
            . "runnable command.\n";
    }

    return 1;
}

sub _command_program {
    my ($command) = @_;

    $command = defined $command ? $command : q{};
    $command =~ s/\A\s+//mxs;
    if ($command =~ /\A'((?:[^']|'\\'')*)'/mxs) {
        my $program = $1;
        $program =~ s/'\\''/'/gmxs;
        return $program;
    }
    if ($command =~ /\A"((?:\\"|[^"])*)"/mxs) {
        my $program = $1;
        $program =~ s/\\"/"/gmxs;
        return $program;
    }

    my ($program) = $command =~ /\A(\S+)/mxs;
    return $program;
}

sub _shell_quote {
    my ($value) = @_;

    my $quoted = defined $value ? $value : q{};
    $quoted =~ s/'/'\\''/gmxs;

    return "'$quoted'";
}

sub _await_worker_exits {
    my ($self, $chaos_hooks) = @_;

    my $window_start = time;
    my $deadline     = $window_start + $self->_total_duration_seconds + $EXIT_GRACE_SECONDS;
    my @pending      = @{$chaos_hooks || []};

    while ((%{$self->{worker_pids}} || @pending) && time < $deadline) {
        my $progressed = $self->_reap_pass;
        while (@pending && time - $window_start >= $pending[0]{hook}{at_seconds}) {
            my $entry = shift @pending;
            $self->_execute_chaos_hook(%{$entry}, window_start => $window_start);
            $progressed = 1;
        }
        if (!$progressed) {
            sleep 0.05;
        }
    }

    $self->_terminate_remaining_workers;

    if (@pending) {
        my $described = join ', ', map { $_->{hook}{id} } @pending;
        croak "chaos hook $described did not fire within the run window\n";
    }

    if (%{$self->{worker_pids}}) {
        my $described = join ', ', sort keys %{$self->{worker_pids}};
        croak "worker $described could not be reaped\n";
    }

    my @failed = grep { !defined $_->{exit_code} || $_->{exit_code} != 0 } @{$self->{worker_results}};
    if (@failed) {
        my $described = join ', ', map { $_->{actor_id} } @failed;
        croak "worker $described did not complete cleanly\n";
    }

    return 1;
}

sub _resolve_chaos_hooks {
    my ($self) = @_;

    my @hooks = sort { $a->{at_seconds} <=> $b->{at_seconds} || $a->{ordinal} <=> $b->{ordinal} }
        @{$self->{plan}{chaos_hooks} || []};
    if (!@hooks) {
        return [];
    }

    my %provider_relays = map { $_->{actor_id} => $_ } $self->_topology_provider_command_relays;
    my @resolved;
    for my $hook (@hooks) {
        if ($NET_ACTIONS{$hook->{action}}) {
            push @resolved, {hook => $hook, guest => $self->_net_target_guest($hook)};
            next;
        }
        my ($ordinal) = $hook->{target} =~ /\Arelay:([0-9]+)\z/mxs;
        my $actor_id  = defined $ordinal  ? sprintf('relay-%03d', $ordinal) : undef;
        my $relay     = defined $actor_id ? $provider_relays{$actor_id}     : undef;
        if (!$relay) {
            croak "chaos hook $hook->{id} targets $hook->{target},"
                . " which has no topology provider lifecycle commands\n";
        }
        push @resolved, {hook => $hook, actor_id => $actor_id, relay => $relay};
    }

    return \@resolved;
}

sub _net_target_guest {
    my ($self, $hook) = @_;

    my ($ordinal) = $hook->{target} =~ /\Aworker-guest:([0-9]+)\z/mxs;
    my $name      = defined $ordinal ? sprintf('worker-guest-%03d', $ordinal) : q{};
    my ($guest)   = grep { $_->name eq $name } @{$self->{worker_guests} || []};
    if (!($guest && $guest->transport eq 'container' && $self->{worker_network})) {
        croak "chaos hook $hook->{id} targets $hook->{target},"
            . " which is not a container guest on a per-run network\n";
    }

    return $guest;
}

sub _execute_chaos_hook {
    my ($self, %args) = @_;

    if ($args{guest}) {
        return $self->_execute_net_chaos_hook(%args);
    }

    my ($hook, $actor_id, $relay) = @args{qw(hook actor_id relay)};
    my $started_at = time;
    my %base       = (
        hook_id        => $hook->{id},
        action         => $hook->{action},
        target         => $hook->{target},
        actor_id       => $actor_id,
        at_seconds     => 0 + $hook->{at_seconds},
        offset_seconds => 0 + sprintf('%.3f', $started_at - $args{window_start}),
    );

    $self->_record_chaos_event(%base, status => 'started');

    my @steps = Overnet::Burner::TopologyProvider->lifecycle_steps($hook->{action});
    my $ok    = eval {
        for my $step (@steps) {
            $self->_run_topology_provider_command(
                actor_id  => $actor_id,
                kind      => $step,
                command   => $relay->{lifecycle}{$step}{command},
                phase     => 'observe',
                log_label => "$hook->{id}-$actor_id-$step",
            );
            if ($step eq 'stop') {
                $self->{topology_provider_started}{$actor_id} = 0;
            }
            if ($step eq 'start') {
                $self->{topology_provider_started}{$actor_id} = 1;
                $self->{topology_provider_needs_stop} = 1;
            }
        }
        1;
    };
    my $duration_ms = int((time - $started_at) * 1000 + 0.5);

    if (!$ok) {
        my $error = $EVAL_ERROR || 'chaos hook failed';
        chomp $error;
        my %failed = (%base, status => 'failed', duration_ms => $duration_ms, error => $error);
        push @{$self->{chaos_results}}, \%failed;
        $self->_record_chaos_event(%failed);
        croak "chaos hook $hook->{id} ($hook->{action} $hook->{target}) failed: $error\n";
    }

    my %completed = (%base, status => 'completed', duration_ms => $duration_ms);
    push @{$self->{chaos_results}}, \%completed;
    $self->_record_chaos_event(%completed);

    return 1;
}

sub _execute_net_chaos_hook {
    my ($self, %args) = @_;

    my ($hook, $guest) = @args{qw(hook guest)};
    my $started_at = time;
    my %base       = (
        hook_id        => $hook->{id},
        action         => $hook->{action},
        target         => $hook->{target},
        guest          => $guest->name,
        at_seconds     => 0 + $hook->{at_seconds},
        offset_seconds => 0 + sprintf('%.3f', $started_at - $args{window_start}),
    );

    $self->_record_chaos_event(%base, status => 'started');

    my $evidence;
    my $ok          = eval { $evidence = $self->_apply_net_action($hook, $guest); 1 };
    my $duration_ms = int((time - $started_at) * 1000 + 0.5);

    if (!$ok) {
        my $error = $EVAL_ERROR || 'chaos hook failed';
        chomp $error;
        my %failed = (%base, status => 'failed', duration_ms => $duration_ms, error => $error);
        push @{$self->{chaos_results}}, \%failed;
        $self->_record_chaos_event(%failed);
        croak "chaos hook $hook->{id} ($hook->{action} $hook->{target}) failed: $error\n";
    }

    my %completed = (%base, status => 'completed', duration_ms => $duration_ms, evidence => $evidence);
    push @{$self->{chaos_results}}, \%completed;
    $self->_record_chaos_event(%completed);

    return 1;
}

sub _apply_net_action {
    my ($self, $hook, $guest) = @_;

    my $action = $hook->{action};
    if ($action eq 'partition') {
        $guest->engine->network_disconnect($self->{worker_network}, $guest->container);
        $self->{guest_net_state}{$guest->name} = {partitioned => 1};
        return $self->_route_evidence($guest);
    }
    if ($action eq 'heal') {
        my $state = delete($self->{guest_net_state}{$guest->name}) || {};
        if ($state->{partitioned}) {
            $guest->engine->network_connect($self->{worker_network}, $guest->container);
        } elsif ($state->{netem}) {
            $self->_exec_net_command($guest, _tc_command(undef));
        }
        return $self->_route_evidence($guest);
    }

    my $netem =
        $action eq 'net-delay'
        ? "delay $hook->{delay_ms}ms" . (defined $hook->{jitter_ms} ? " $hook->{jitter_ms}ms" : q{})
        : "loss $hook->{loss_percent}%";
    my $evidence = $self->_exec_net_command($guest, _tc_command($netem));
    $self->{guest_net_state}{$guest->name} = {netem => 1};

    return $evidence;
}

sub _tc_command {
    my ($netem) = @_;

    my $resolve = "dev=\$(ip -o route show default); dev=\"\${dev#*dev }\"; dev=\"\${dev%% *}\"; [ -n \"\$dev\" ]";
    my $apply =
        defined $netem
        ? "tc qdisc replace dev \"\$dev\" root netem $netem"
        : "tc qdisc del dev \"\$dev\" root";

    return "$resolve && $apply && tc qdisc show dev \"\$dev\"";
}

sub _exec_net_command {
    my ($self, $guest, $command) = @_;

    # stderr is merged so a failed action records its cause (tc missing, no
    # capability) in the ledger instead of a bare command line.
    my ($output, $status) = $guest->engine->exec_capture($guest->container, "{ $command; } 2>&1");
    if ($status != 0) {
        my $detail = defined $output && length $output ? $output : 'no output';
        chomp $detail;
        croak 'guest ' . $guest->name . " could not run: $command: $detail\n";
    }

    return defined $output ? $output : q{};
}

sub _route_evidence {
    my ($self, $guest) = @_;

    return $self->_exec_net_command($guest, 'ip -o route show default');
}

sub _record_chaos_event {
    my ($self, %args) = @_;

    $self->{ledger}->append_runner_event(
        {
            runner     => $self->name,
            phase      => 'observe',
            event_kind => 'chaos_hook',
            %args,
        }
    );

    return 1;
}

1;

=head1 NAME

Overnet::Burner::Runner::RexLocalWorkers - local runner that launches workers

=head1 DESCRIPTION

This class coordinates the lifecycle. Private roles own guest resources,
worker readiness and process reaping, and evidence collection. Worker-role
dispatch and policy remain here; none of the roles is a user-selectable
plugin or a new scenario entry point.

Extends the provider runner to launch worker processes for plan actors under
the worker contract in F<docs/workers.md>: it writes each actor's
worker-input-v1 document, starts one worker process per actor whose role has
a reference worker, sequences readiness (subscribers and readers before
publishers), waits for orderly exits within the run duration plus grace,
and concatenates the collected metric streams into the run's aggregated
C<metrics.jsonl> artifact. Actor roles without a reference worker are
recorded as explicitly skipped.

It also executes the plan's chaos hooks under the contract in
F<docs/chaos.md>: once every worker is ready the workload window opens, and
each hook fires at its scheduled offset, recorded as C<chaos_hook> ledger
events. Lifecycle hooks run the target relay's topology provider lifecycle
commands. Network hooks act on container worker guests attached to the
per-run network: C<net-delay> and C<net-loss> shape the guest's
default-route interface with C<tc netem> through the container engine,
C<partition> disconnects the guest from the per-run network, and C<heal>
undoes whichever fault is active; each completed network hook records the
captured post-action state as C<evidence>. A hook that cannot execute
fails the run.

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $runner = Overnet::Burner::Runner->load(name => 'rex-local-workers', %args);

=head1 SUBROUTINES/METHODS

=head2 prepare

Initialize run state, prepare guests, and capture their clock observations.

=head2 observe

Coordinate worker execution and wait for the run to finish.

=head2 collect

Collect provider and worker evidence before releasing the guest resources.

=head2 summary_fields

Include the existing per-worker and run-event results in the provider summary.

=head2 teardown_on_signal

Terminate and reap tracked workers before releasing run-owned guests.

=head2 cleanup_after_lifecycle_failure

Stop tracked workers, attempt to preserve their logs, and release guest resources.

=head1 DIAGNOSTICS

Worker launch, readiness, and exit failures are reported through exceptions
after being recorded as runner events.

=head1 CONFIGURATION AND ENVIRONMENT

The worker command is resolved first from the scenario's
C<provision.workers.worker>, then from the C<OVERNET_BURNER_WORKER>
environment variable, and finally from C<overnet-burner worker>. For locally
provisioned workers, the default worker command reuses the same
C<overnet-burner> executable that launched the run. The command is
pre-flighted before any local worker launches, so missing custom worker
commands fail with an actionable error rather than at worker start. See
F<docs/workers.md>.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

No known incompatibilities are documented.

=head1 BUGS AND LIMITATIONS

All current plan actor roles have reference workers. If a plan ever carries
an actor role without one, that actor is skipped with an explicit runner
event rather than silently ignored.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
