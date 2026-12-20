package Overnet::Burner::Workflow::RelayEvidence;

use strictures 2;

use Overnet::Burner::TopologyProvider;
use Overnet::Burner::Util qw(json_text read_json_file);

our $VERSION = '0.001';

sub steps {
  my @restart = Overnet::Burner::TopologyProvider->lifecycle_steps('restart');
  return ('start', 'health', 'publish', 'read-before', (map {"restart-$_"} @restart), 'read-after', 'release');
}

sub verdict {
  my ($class, $directory, $control) = @_;
  my @unknown = qw(inconclusive_partial_run resilience);
  my ($plan, $report, $build, $cleanup) =
    map { _optional_artifact("$directory/$_") }
    qw(workflow-plan.json workflow-report.json relay-build.json relay-cleanup.json);
  my @names    = $class->steps;
  my $proof_id = _plan_id($plan, $control, \@names);
  if (!defined $proof_id) {
    return @unknown;
  }
  if (json_text($cleanup) ne json_text({proof_id => $proof_id, owned_processes => 0, private_fixture_removed => 1})) {
    return @unknown;
  }
  if ( ref $report ne 'HASH'
    || ($report->{provider}                // q{}) ne 'relay-restart'
    || ($report->{workflow_report_version} // 0) ne '1'
    || ($report->{proof_id}                // q{}) ne $proof_id) {
    return @unknown;
  }
  my $first_failure = _check_rows($report, \@names);
  if (!defined $first_failure) {
    return @unknown;
  }

  if (ref $first_failure && ($first_failure->{reason} // q{}) eq 'provider_error') {
    return qw(orchestration_failed orchestration);
  }
  if (!_same_build($build, $proof_id)) {
    return @unknown;
  }
  if (ref $first_failure) {

    # An observed baseline failure stays in the journal but is not data loss.
    return qw(resilience_failed resilience)
      if json_text($first_failure) eq json_text(
      {
        id        => 'read-after',
        operation => 'read-after',
        kind      => 'check',
        status    => 'failed',
        reason    => 'condition_not_met',
        evidence  => {eose => 1, exact_match => 0},
      }
      );
    return @unknown;
  }
  if (($report->{verdict} // q{}) ne 'passed' || $control ne 'none') {
    return @unknown;
  }
  return qw(resilience_passed resilience);
}

sub _optional_artifact {
  my ($path) = @_;

  # Even if a read fails, this map element must retain its place.
  my $artifact;
  my $read = eval {
    $artifact = read_json_file($path);
    1;
  };
  return $read ? $artifact : undef;
}

sub _plan_id {
  my ($plan, $control, $names) = @_;
  if (ref $plan ne 'HASH') {
    return;
  }
  my $proof_id = $plan->{proof_id} // q{};
  my %controls = map { $_ => 1 } qw(none empty-store observer-unavailable);
  if ($proof_id !~ /\A[0-9a-f]{64}\z/mxs || !defined $control || !$controls{$control}) {
    return;
  }
  my $required = {
    workflow_version => 1,
    provider         => 'relay-restart',
    control          => $control,
    proof_id         => $proof_id,
    steps            => [map { {id => $_, operation => $_} } @{$names}],
  };
  return json_text($plan) eq json_text($required) ? $proof_id : undef;
}

sub _same_build {
  my ($build, $proof_id) = @_;
  if (ref $build ne 'HASH') {
    return;
  }
  my $launcher = $build->{launcher_sha256} // q{};
  return
       ($build->{proof_id} // q{}) eq $proof_id
    && $launcher =~ /\A[0-9a-f]{64}\z/mxs
    && json_text($build->{launchers}) eq json_text([$launcher, $launcher]);
}

sub _check_rows {
  my ($report, $names) = @_;
  my @names  = @{$names};
  my $rows   = $report->{steps};
  my %expect = (
    start            => {generation  => 1},
    health           => {generation  => 1},
    publish          => {accepted    => 1, writer_closed => 1},
    'read-before'    => {exact_match => 1, eose          => 1},
    'restart-stop'   => {reaped      => 1},
    'restart-start'  => {generation  => 2},
    'restart-health' => {generation  => 2},
    'read-after'     => {exact_match => 1, eose => 1},
    release          => {reaped      => 1},
  );
  my %checks = map { $_ => 1 } qw(health read-before restart-health read-after);
  my $first_failure;
  if (ref $rows ne 'ARRAY' || @{$rows} != @names) {
    return;
  }
  for my $index (0 .. $#names) {
    my $name = $names[$index];
    my $row  = $rows->[$index];
    my $kind = $checks{$name} ? 'check' : 'action';
    if (ref $row ne 'HASH') {
      return;
    }
    my %stage = (id => $name, operation => $name, kind => $kind);
    if (defined $first_failure) {
      if (json_text($row) ne json_text({%stage, status => 'not_run', reason => 'not_reached'})) {
        return;
      }
      next;
    }
    if (($row->{status} // q{}) eq 'passed') {
      if (json_text($row) ne json_text({%stage, status => 'passed', reason => 'observed', evidence => $expect{$name}}))
      {
        return;
      }
      next;
    }
    if (json_text({map { $_ => $row->{$_} } qw(id operation kind)}) ne json_text(\%stage)) {
      return;
    }
    return if ($row->{status} // q{}) ne 'failed' || ($report->{verdict} // q{}) ne 'failed';
    $first_failure = $row;
  }
  return $first_failure // 0;
}

1;

=head1 NAME

Overnet::Burner::Workflow::RelayEvidence - interpret a live relay recovery journal

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my ($verdict, $classification) =
    Overnet::Burner::Workflow::RelayEvidence->verdict($run_dir, $control);

=head1 DESCRIPTION

A summary word is not evidence: replay the ordered observations before
classifying a completed run. No live client is needed to rebuild the report.

=head1 SUBROUTINES/METHODS

=head2 steps

Required operations, including the normal provider restart sequence.

=head2 verdict

Return the report-v1 verdict and class for a completed recovery run.

=head1 DIAGNOSTICS

Missing or contradictory proof artifacts yield an inconclusive result.

=head1 CONFIGURATION AND ENVIRONMENT

The normalized control is checked against the retained plan.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

This workflow does not target external relay deployments.

=head1 BUGS AND LIMITATIONS

This interpreter does not authenticate an adversarial bundle.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
