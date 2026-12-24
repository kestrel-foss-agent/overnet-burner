package Overnet::Burner::Runner::RexLocalWorkers::GuestResources;

use strictures 2;
use Moo::Role;

use Carp       qw(croak);
use English    qw(-no_match_vars);
use File::Path qw(make_path);
use File::Spec;
use IO::Socket::INET ();
use Time::HiRes      qw(sleep time);

use Overnet::Burner::ContainerEngine;
use Overnet::Burner::Guest::Container;
use Overnet::Burner::Guest::Exec;
use Overnet::Burner::Guest::SSH;
use Overnet::Burner::Guest::Virtual;
use Overnet::Burner::Hardware ();
use Overnet::Burner::ReferenceImage;
use Overnet::Burner::Util qw(json_text read_file read_json_file write_file);

use Overnet::Core::Process;

our $VERSION = '0.001';

my $VIRTUAL_BOOT_TIMEOUT_SECONDS = 180;
my $DEFAULT_VM_MEMORY_MB         = 1024;

sub _provision_worker_guests {
    my ($self) = @_;

    my $config    = read_json_file(File::Spec->catfile($self->{run_dir}, 'config.normalized.json'));
    my $provision = ref $config->{provision} eq 'HASH'  ? $config->{provision}  : {};
    my $workers   = ref $provision->{workers} eq 'HASH' ? $provision->{workers} : {};
    my $how       = $workers->{how} || 'local';

    $self->_progress_event(action => 'provision', target => 'workers', method => $how, status => 'started');

    $self->{worker_command} = $workers->{worker};

    # Constructed guests are registered as they come up so a failure partway
    # through provisioning still tears down everything already built.
    $self->{worker_guests} = [];
    if ($how eq 'connect') {
        push @{$self->{worker_guests}}, $self->_connect_guests($workers, 'workers');
    } elsif ($how eq 'container') {
        $self->_container_guests($workers, $config->{chaos} || []);
    } elsif ($how eq 'virtual') {
        $self->_virtual_guests($workers);
    } else {
        push @{$self->{worker_guests}}, Overnet::Burner::Guest::Exec->new(name => 'local', role => 'workers');
    }

    my @guests = @{$self->{worker_guests}};
    $self->{actor_guests} = {};
    for my $actor ($self->_worker_actors) {
        my $guest = $guests[(($actor->{ordinal} || 1) - 1) % @guests];
        $self->{actor_guests}{$actor->{id}} = $guest;
    }

    my $engine        = $self->{worker_engine};
    my @guest_records = map { _guest_record($_) } @guests;
    my %placement     = map { $_ => $self->{actor_guests}{$_}->name } keys %{$self->{actor_guests}};
    write_file(
        File::Spec->catfile($self->{run_dir}, 'guests.json'),
        json_text(
            {
                guests    => \@guest_records,
                placement => \%placement,
                $engine ? (engine => {name => $engine->name, version => $engine->version}) : (),
                $self->{worker_network}
                ? (network => {name => $self->{worker_network}, mode => 'bridge'})
                : (),
                exists $workers->{hardware} ? (hardware_requirements => $workers->{hardware}) : (),
            }
        ),
    );

    $self->_progress_event(action => 'provision', target => 'workers', method => $how, status => 'completed');

    return 1;
}

sub _connect_guests {
    my ($self, $spec, $group) = @_;
    $group ||= 'workers';
    my $prefix = $group eq 'relays' ? 'relay' : 'worker';

    my @guests;
    my $ordinal = 0;
    for my $entry (@{$spec->{guests} || []}) {
        $ordinal++;
        push @guests,
            Overnet::Burner::Guest::SSH->new(
            name    => sprintf('%s-guest-%03d', $prefix, $ordinal),
            role    => $group,
            address => $entry->{address},
            exists $entry->{user} ? (user => $entry->{user}) : (),
            exists $entry->{port} ? (port => $entry->{port}) : (),
            exists $entry->{key}  ? (key  => $entry->{key})  : (),
            );
    }

    return @guests;
}

sub _provision_relay_guests {
    my ($self) = @_;

    my $config    = read_json_file(File::Spec->catfile($self->{run_dir}, 'config.normalized.json'));
    my $provision = ref $config->{provision} eq 'HASH' ? $config->{provision} : {};
    my $relays    = ref $provision->{relays} eq 'HASH' ? $provision->{relays} : {};
    my $how       = $relays->{how} || 'local';

    $self->_progress_event(action => 'provision', target => 'relays', method => $how, status => 'started');

    # Connect and container place relays on their own guests. Local keeps them
    # on the controller host, where the base runner already runs lifecycle.
    $self->{relay_actor_guests} = {};
    if ($how eq 'local') {
        $self->_progress_event(action => 'provision', target => 'relays', method => $how, status => 'completed');
        return 1;
    }

    my @guests =
          $how eq 'connect'   ? $self->_connect_guests($relays, 'relays')
        : $how eq 'container' ? $self->_relay_container_guests($relays)
        :                       ();
    if (!@guests) {
        $self->_progress_event(action => 'provision', target => 'relays', method => $how, status => 'completed');
        return 1;
    }
    $self->{relay_guests} = \@guests;

    for my $actor ($self->_relay_actors) {
        my $guest = $guests[(($actor->{ordinal} || 1) - 1) % @guests];
        $self->{relay_actor_guests}{$actor->{id}} = $guest;
    }

    my @guest_records = map { _guest_record($_) } @guests;
    my %placement     = map { $_ => $self->{relay_actor_guests}{$_}->name } keys %{$self->{relay_actor_guests}};
    my $engine        = $self->{relay_engine};
    write_file(
        File::Spec->catfile($self->{run_dir}, 'relay-guests.json'),
        json_text(
            {
                guests    => \@guest_records,
                placement => \%placement,
                $engine ? (engine => {name => $engine->name, version => $engine->version}) : (),
                $self->{worker_network}
                ? (network => {name => $self->{worker_network}, mode => 'bridge'})
                : (),
                exists $relays->{hardware} ? (hardware_requirements => $relays->{hardware}) : (),
            }
        ),
    );

    $self->_progress_event(action => 'provision', target => 'relays', method => $how, status => 'completed');

    return 1;
}

sub _relay_container_guests {
    my ($self, $relays) = @_;

    my $engine   = Overnet::Burner::ContainerEngine->detect(engine => $relays->{engine} || 'auto');
    my $manifest = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
    my $run_id   = $manifest->{run_id};
    my $network  = $self->_container_network($engine, $relays->{network} || 'bridge');
    my $image    = $self->_container_image($engine, $relays);

    $self->{relay_engine} = $engine;

    my @guests;
    for my $ordinal (1 .. ($relays->{count} || 1)) {
        my $guest_name = sprintf 'relay-guest-%03d', $ordinal;
        my $alias      = sprintf 'relay-%03d',       $ordinal;
        my $container  = "burner-$run_id-$guest_name";

        my $guest = Overnet::Burner::Guest::Container->new(
            name      => $guest_name,
            role      => 'relays',
            engine    => $engine,
            container => $container,
            image     => $image,
            alias     => $alias,
        );
        push @{$self->{relay_guests}}, $guest;
        push @guests,                  $guest;

        $self->_progress_event(
            action => 'launch_guest',
            target => 'relays',
            method => 'container',
            guest  => $guest_name,
            status => 'started',
        );
        $engine->run_detached(
            name            => $container,
            image           => $image,
            network         => $network,
            network_aliases => [$alias],
            command         => ['sleep', 'infinity'],
        );
        $self->_progress_event(
            action => 'launch_guest',
            target => 'relays',
            method => 'container',
            guest  => $guest_name,
            status => 'completed',
        );
    }

    return @guests;
}

sub _relay_actors {
    my ($self) = @_;

    return @{$self->{plan}{relays} || []};
}

sub _container_network {
    my ($self, $engine, $network) = @_;

    if ($network ne 'bridge') {
        return $network;
    }

    if ($self->{worker_network}) {
        return $self->{worker_network};
    }

    my $manifest = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
    my $name     = "burner-$manifest->{run_id}";
    $self->_progress_event(
        action  => 'create_network',
        target  => 'containers',
        method  => 'container',
        network => $name,
        engine  => $engine->name,
        status  => 'started',
    );
    $engine->network_create($name);
    $self->_progress_event(
        action  => 'create_network',
        target  => 'containers',
        method  => 'container',
        network => $name,
        engine  => $engine->name,
        status  => 'completed',
    );
    $self->{worker_network} = $name;
    $self->{worker_engine} ||= $engine;

    return $name;
}

sub _container_image {
    my ($self, $engine, $spec) = @_;

    my $image = $spec->{image} || croak "container image is required\n";
    if (($spec->{managed_image} || q{}) ne 'reference') {
        return $image;
    }

    my $key = join "\0", $engine->name, $image;
    if (!$self->{managed_images}{$key}) {
        $self->_progress_event(
            action => 'ensure_image',
            target => 'containers',
            method => 'container',
            image  => $image,
            engine => $engine->name,
            status => 'started',
        );
        Overnet::Burner::ReferenceImage->ensure(engine => $engine, run_dir => $self->{run_dir}, tag => $image);
        $self->_progress_event(
            action => 'ensure_image',
            target => 'containers',
            method => 'container',
            image  => $image,
            engine => $engine->name,
            status => 'completed',
        );
        $self->{managed_images}{$key} = 1;
    }

    return $image;
}

sub _virtual_guests {
    my ($self, $workers) = @_;

    my $manifest = read_json_file(File::Spec->catfile($self->{run_dir}, 'manifest.json'));
    my $run_id   = $manifest->{run_id};

    my $image = $workers->{image};
    if (!-r $image) {
        croak "provision.workers.image $image does not exist or is unreadable\n";
    }

    my %minimums  = Overnet::Burner::Hardware::requirement_minimums($workers->{hardware} || {});
    my $memory_mb = $minimums{memory_mb}            || $DEFAULT_VM_MEMORY_MB;
    my $cpus      = $minimums{cpus}                 || 1;
    my $accel     = $ENV{OVERNET_BURNER_QEMU_ACCEL} || (-w '/dev/kvm' ? 'kvm' : 'tcg');

    my $virtual_dir = File::Spec->catdir($self->{run_dir}, 'virtual');
    make_path($virtual_dir);
    my $key        = _generate_ssh_key($virtual_dir);
    my $public_key = read_file("$key.pub");

    for my $ordinal (1 .. ($workers->{count} || 1)) {
        my $guest_name = sprintf 'worker-guest-%03d', $ordinal;
        my $vm_name    = "burner-$run_id-$guest_name";
        my $guest_dir  = File::Spec->catdir($virtual_dir, $guest_name);
        make_path($guest_dir);
        my $seed = _seed_iso(
            guest_dir  => $guest_dir,
            vm_name    => $vm_name,
            guest_name => $guest_name,
            public_key => $public_key,
        );
        my $port     = _free_port();
        my $pid_file = File::Spec->catfile($guest_dir, 'qemu.pid');

        # Registered before the launch: qemu can partially start (writing its pid
        # file) and still fail, and only a registered guest is destroyed by failure
        # cleanup. Mirrors the container path.
        push @{$self->{worker_guests}},
            Overnet::Burner::Guest::Virtual->new(
            name      => $guest_name,
            role      => 'workers',
            address   => '127.0.0.1',
            port      => $port,
            user      => 'burner',
            key       => $key,
            pid_file  => $pid_file,
            image     => $image,
            memory_mb => $memory_mb,
            cpus      => $cpus,
            accel     => $accel,
            );
        _launch_vm(
            vm_name     => $vm_name,
            image       => $image,
            memory_mb   => $memory_mb,
            cpus        => $cpus,
            accel       => $accel,
            seed        => $seed,
            port        => $port,
            pid_file    => $pid_file,
            console_log => File::Spec->catfile($guest_dir, 'console.log'),
        );
    }

    $self->_await_guests_reachable;

    return 1;
}

sub _generate_ssh_key {
    my ($dir) = @_;

    my $key    = File::Spec->catfile($dir, 'id_ed25519');
    my $keygen = $ENV{OVERNET_BURNER_SSH_KEYGEN} || 'ssh-keygen';
    my $result = Overnet::Core::Process->run(
        argv   => [$keygen, '-q', '-t', 'ed25519', '-N', q{}, '-f', $key],
        stdout => 'inherit',
    );
    if ($result->{error} || $result->{status} != 0) {
        croak "could not generate a guest ssh key with $keygen\n";
    }

    return $key;
}

sub _seed_iso {
    my (%args) = @_;

    my $public_key = $args{public_key};
    chomp $public_key;
    my $user_data = File::Spec->catfile($args{guest_dir}, 'user-data');
    write_file($user_data, <<"USERDATA");
#cloud-config
users:
  - name: burner
    shell: /bin/sh
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $public_key
USERDATA
    my $meta_data = File::Spec->catfile($args{guest_dir}, 'meta-data');
    write_file($meta_data, "instance-id: $args{vm_name}\nlocal-hostname: $args{guest_name}\n");

    my $iso         = File::Spec->catfile($args{guest_dir}, 'seed.iso');
    my $genisoimage = $ENV{OVERNET_BURNER_GENISOIMAGE} || 'genisoimage';
    my $result      = Overnet::Core::Process->run(
        argv =>
            [$genisoimage, '-quiet', '-output', $iso, '-volid', 'cidata', '-joliet', '-rock', $user_data, $meta_data],
        stdout => 'inherit',
    );
    if ($result->{error} || $result->{status} != 0) {
        croak "could not build the cloud-init seed with $genisoimage\n";
    }

    return $iso;
}

sub _launch_vm {
    my (%args) = @_;

    my $qemu   = $ENV{OVERNET_BURNER_QEMU} || 'qemu-system-x86_64';
    my $format = $args{image} =~ /[.]qcow2\z/mxs ? 'qcow2' : 'raw';
    my $cpu    = $args{accel} eq 'kvm'           ? 'host'  : 'max';

    # The seed rides a virtio disk, not a CDROM: cloud kernels (Debian's
    # cloud-amd64, for one) ship no SATA/AHCI drivers, so a -cdrom seed is
    # invisible to exactly the images this method exists to boot.
    my @argv = (
        $qemu,               '-name',
        $args{vm_name},      '-machine',
        'q35',               '-m',
        "$args{memory_mb}M", '-smp',
        $args{cpus},         '-accel',
        $args{accel},        '-cpu',
        $cpu,                '-snapshot',
        '-drive',            "file=$args{image},format=$format,if=virtio",
        '-drive',            "file=$args{seed},format=raw,if=virtio,readonly=on",
        '-netdev',           "user,id=net0,hostfwd=tcp:127.0.0.1:$args{port}-:22",
        '-device',           'virtio-net-pci,netdev=net0',
        '-display',          'none',
        '-serial',           "file:$args{console_log}",
        '-daemonize',        '-pidfile',
        $args{pid_file},
    );
    my $result = Overnet::Core::Process->run(argv => \@argv, stdout => 'inherit');
    if ($result->{error} || $result->{status} != 0) {
        croak "$qemu could not launch $args{vm_name}\n";
    }

    return 1;
}

sub _free_port {
    my $socket = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Listen    => 1,
        Proto     => 'tcp',
    ) or croak "could not find a free port: $OS_ERROR\n";
    my $port = $socket->sockport;
    close $socket or croak "close port probe: $OS_ERROR\n";

    return $port;
}

sub _await_guests_reachable {
    my ($self) = @_;

    my $timeout  = $ENV{OVERNET_BURNER_VIRTUAL_BOOT_TIMEOUT} || $VIRTUAL_BOOT_TIMEOUT_SECONDS;
    my $deadline = time + $timeout;
    my @pending  = @{$self->{worker_guests}};
    while (@pending) {
        @pending = grep { !$_->reachable } @pending;
        if (!@pending) {
            return 1;
        }
        if (time >= $deadline) {
            croak 'virtual guest ' . $pending[0]->name . " did not become reachable within ${timeout}s\n";
        }
        sleep 1;
    }

    return 1;
}

sub _guest_record {
    my ($guest) = @_;

    my %guest_record = (
        name      => $guest->name,
        role      => $guest->role,
        transport => $guest->transport,
    );
    if ($guest->transport eq 'ssh') {
        $guest_record{address} = $guest->address;
        for my $field (qw(user port key)) {
            if (defined $guest->$field) {
                $guest_record{$field} = $guest->$field;
            }
        }
    }
    if ($guest->transport eq 'container') {
        $guest_record{container} = $guest->container;
        $guest_record{image}     = $guest->image;
        if (defined $guest->alias) {
            $guest_record{alias} = $guest->alias;
        }
        if (@{$guest->cap_add}) {
            $guest_record{cap_add} = $guest->cap_add;
        }
    }
    if ($guest->isa('Overnet::Burner::Guest::Virtual')) {
        $guest_record{method}    = $guest->provision_method;
        $guest_record{image}     = $guest->image;
        $guest_record{accel}     = $guest->accel;
        $guest_record{memory_mb} = 0 + $guest->memory_mb;
        $guest_record{cpus}      = 0 + $guest->cpus;
    }

    return \%guest_record;
}

sub _destroy_worker_guests {
    my ($self) = @_;

    for my $guest (@{$self->{worker_guests} || []}) {
        $guest->destroy;
    }

    return 1;
}

sub _destroy_relay_guests {
    my ($self) = @_;

    for my $guest (@{$self->{relay_guests} || []}) {
        $guest->destroy;
    }

    return 1;
}

sub _destroy_container_network {
    my ($self) = @_;

    if (!$self->{worker_network}) {
        return 1;
    }

    my $engine = $self->{worker_engine} || $self->{relay_engine};
    if ($engine) {
        $engine->network_remove($self->{worker_network});
    }
    $self->{worker_network} = undef;

    return 1;
}

sub _destroy_constructed_guests {
    my ($self) = @_;

    $self->_destroy_worker_guests;
    $self->_destroy_relay_guests;
    $self->_destroy_container_network;

    return 1;
}

sub _guest_for {
    my ($self, $actor_id) = @_;

    return $self->{actor_guests}{$actor_id} || $self->{worker_guests}[0];
}

1;

=head1 NAME

Overnet::Burner::Runner::RexLocalWorkers::GuestResources - private guest resource lifecycle

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  # Consumed privately by Overnet::Burner::Runner::RexLocalWorkers.

=head1 DESCRIPTION

Constructs and records run-owned guests, maps actors to guests, and tears down
registered guests and their network. Connected operator-owned guests retain
their own transport-specific destruction semantics.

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
