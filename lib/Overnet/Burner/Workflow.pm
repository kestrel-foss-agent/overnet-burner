package Overnet::Burner::Workflow;

use strictures 2;

use Carp    qw(croak);
use English qw(-no_match_vars);
use File::Spec;
use File::Temp qw(tempdir tempfile);
use YAML::PP;

use Overnet::Burner::Workflow::SampleArchive;

use Overnet::Burner::Util qw(checked_close checked_print json_text read_file write_file);

our $VERSION = '0.001';

# Only source-reviewed providers belong here. A scenario selects a literal
# entry, never a command, module name, endpoint, filesystem path or worker.
my %PROVIDERS = ('sample-archive' => Overnet::Burner::Workflow::SampleArchive->operations,);

sub load_file {
    my ($class, $path) = @_;
    my $yaml      = YAML::PP->new(schema => ['Core']);
    my @documents = $yaml->load_string(read_file($path));
    croak "expected exactly one workflow document\n" if @documents != 1;
    my $plan = $documents[0];
    _keys($plan, qw(workflow_version provider steps));
    croak "unsupported workflow_version\n"
        if ref $plan->{workflow_version} || ($plan->{workflow_version} // q{}) ne '1';
    my $name = $plan->{provider};
    croak "unknown workflow provider\n" if !defined $name || ref $name || !exists $PROVIDERS{$name};
    croak "steps must be a non-empty sequence\n" if ref $plan->{steps} ne 'ARRAY' || !@{$plan->{steps}};

    my %seen;
    my $checks = 0;
    for my $step (@{$plan->{steps}}) {
        _keys($step, qw(id operation));
        my $id = $step->{id};
        croak "expected a short, unique workflow step id\n"
            if !defined $id
            || ref $id
            || $id !~ /\A[a-z][a-z0-9-]{0,63}\z/mxs
            || $seen{$id}++;
        my $op = $step->{operation};
        croak "unknown workflow operation for $id\n" if !defined $op || ref $op || !exists $PROVIDERS{$name}{$op};
        if ($PROVIDERS{$name}{$op}[0] eq 'check') {
            $checks++;
        }
    }
    croak "workflow must declare at least one check\n" if !$checks;
    return $plan;
}

sub _keys {
    my ($object, @allowed) = @_;
    croak "expected a workflow mapping\n" if ref $object ne 'HASH';
    my %allowed = map { $_ => 1 } @allowed;
    for my $key (keys %{$object}) {
        croak "unknown workflow field: $key\n" if !$allowed{$key};
    }
    return;
}

sub run_file {
    my ($class, $path, $run_dir) = @_;
    my $plan = $class->load_file($path);
    mkdir $run_dir, 0700 or croak "create new workflow directory $run_dir: $OS_ERROR\n";
    return $class->run_prepared($plan, $run_dir, $PROVIDERS{$plan->{provider}}, scalar tempdir(CLEANUP => 1));
}

# A trusted runner can supply its already provisioned run-scoped resources;
# this is not a callback or module name selectable from a scenario document.
sub run_prepared {
    my ($class, $plan, $run_dir, $registry, $state) = @_;
    my @steps = map {
        {
            id        => $_->{id},
            operation => $_->{operation},
            kind      => $registry->{$_->{operation}}[0],
            status    => 'not_run',
            reason    => 'not_reached',
        }
    } @{$plan->{steps}};
    my $report = {
        workflow_report_version => 1,
        provider                => $plan->{provider},
        exists $plan->{proof_id} ? (proof_id => $plan->{proof_id}) : (),
        verdict => 'incomplete',
        steps   => \@steps,
    };
    write_file(File::Spec->catfile($run_dir, 'workflow-plan.json'), json_text($plan));
    _save_report($run_dir, $report);

    # The fixture's state is not evidence. Never expose callback return data,
    # command output, exceptions, or fixture bytes in the public result.
    for my $step (@steps) {
        @{$step}{qw(status reason)} = qw(unconfirmed started_no_result);
        _save_report($run_dir, $report);
        my $observed;
        my $ok = eval {
            $observed = $registry->{$step->{operation}}[1]->($state);
            1;
        };
        if (!$ok) {
            @{$step}{qw(status reason)} = qw(failed provider_error);
        } elsif (!defined $observed) {
            @{$step}{qw(status reason)} = qw(not_run no_observation);
        } elsif (ref $observed eq 'HASH'
            && defined $observed->{pass}
            && !ref $observed->{pass}
            && $observed->{pass} eq '1') {
            @{$step}{qw(status reason)} = qw(passed observed);
        } else {
            @{$step}{qw(status reason)} = qw(failed condition_not_met);
        }

        # Report only registered numeric values or the names of unavailable fields.
        if (ref $observed eq 'HASH') {
            for my $field (@{$registry->{$step->{operation}}[2]}) {
                my $value = $observed->{$field};
                if (defined $value && !ref $value && $value =~ /\A[0-9]{1,12}\z/mxs) {
                    $step->{evidence}{$field} = 0 + $value;
                } else {
                    push @{$step->{missing_evidence_fields}}, $field;
                }
            }
        }
        if ($step->{status} eq 'passed' && exists $step->{missing_evidence_fields}) {
            @{$step}{qw(status reason)} = qw(not_run missing_evidence);
        }
        if ($step->{status} ne 'passed') {
            $report->{verdict} = $step->{status} eq 'failed' ? 'failed' : 'incomplete';
            _save_report($run_dir, $report);
            return $report;
        }
        _save_report($run_dir, $report);
    }
    $report->{verdict} = 'passed';
    _save_report($run_dir, $report);
    return $report;
}

sub _save_report {
    my ($dir,    $report) = @_;
    my ($handle, $tmp)    = tempfile('workflow-report-XXXXXX', DIR => $dir, UNLINK => 1);
    checked_print($handle, json_text($report));
    checked_close($handle, $tmp);
    rename $tmp, File::Spec->catfile($dir, 'workflow-report.json')
        or croak "commit workflow report: $OS_ERROR\n";
    return;
}

1;

=head1 NAME

Overnet::Burner::Workflow - ordered local conformance scenarios

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $result = Overnet::Burner::Workflow->run_file($scenario, $new_directory);

=head1 DESCRIPTION

Executes required operations in declaration order against a reviewed local
provider, persisting an incomplete result before running any operation.

=head1 SUBROUTINES/METHODS

=head2 load_file

Read and validate one workflow YAML document without executing it.

=head2 run_prepared

Execute an already validated plan using its reviewed operation table and
run-local state, journaling required checks in an existing results directory.

=head2 run_file

Validate and run a workflow in a new results directory. Return its report.

=head1 DIAGNOSTICS

Invalid input or failure to save evidence raises an exception. Failed or
unobserved operations are recorded in the returned report.

=head1 CONFIGURATION AND ENVIRONMENT

The workflow document selects the registered provider and step order.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

Workflow scenarios are separate from load scenarios.

=head1 BUGS AND LIMITATIONS

The sample archive is a local fixture, not a live hosting move.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
