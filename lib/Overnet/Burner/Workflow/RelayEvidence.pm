package Overnet::Burner::Workflow::RelayEvidence;

use strictures 2;

use Overnet::Burner::TopologyProvider;
use Overnet::Burner::Util qw(json_text read_json_file);

our $VERSION = '0.001';

sub steps {
  my @restart = Overnet::Burner::TopologyProvider->lifecycle_steps('restart');
  return ('start', 'health', 'publish', 'read-before', (map { "restart-$_" } @restart), 'read-after', 'release');
}

sub verdict {
  my ($class, $directory, $control) = @_;
  my @unknown = qw(inconclusive_partial_run resilience);
  my ($plan, $report, $build, $cleanup) = map {
    # A failed read must occupy its slot, not shift the subsequent artifacts.
    scalar eval { read_json_file("$directory/$_") }
  } qw(workflow-plan.json workflow-report.json relay-build.json relay-cleanup.json);
  my @names = $class->steps;
  my $proof_id = _plan_id($plan, $control, \@names);
  return @unknown unless defined $proof_id;
  return @unknown unless json_text($cleanup)
    eq json_text({proof_id => $proof_id, owned_processes => 0, private_fixture_removed => 1});
  return @unknown unless ref $report eq 'HASH' && ($report->{provider} // q{}) eq 'relay-restart'
    && ($report->{workflow_report_version} // 0) eq '1' && ($report->{proof_id} // q{}) eq $proof_id;
  my $first_failure = _check_rows($report, \@names);
  return @unknown unless defined $first_failure;
  if (ref $first_failure && ($first_failure->{reason} // q{}) eq 'provider_error') {
    return qw(orchestration_failed orchestration);
  }
  return @unknown unless _same_build($build, $proof_id);
  if (ref $first_failure) {
    # An observed baseline failure stays in the journal but is not data loss.
    return qw(resilience_failed resilience)
      if json_text($first_failure) eq json_text({
        id => 'read-after', operation => 'read-after', kind => 'check', status => 'failed',
        reason => 'condition_not_met', evidence => {eose => 1, exact_match => 0},
      });
    return @unknown;
  }
  return @unknown unless ($report->{verdict} // q{}) eq 'passed' && $control eq 'none';
  return qw(resilience_passed resilience);
}

sub _plan_id {
  my ($plan, $control, $names) = @_;
  return unless ref $plan eq 'HASH';
  my $proof_id = $plan->{proof_id} // q{};
  return unless $proof_id =~ /\A[0-9a-f]{64}\z/mxs;
  return unless defined $control && $control =~ /\A(?:none|empty-store|observer-unavailable)\z/mxs;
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
  return unless ref $build eq 'HASH';
  my $launcher = $build->{launcher_sha256} // q{};
  return ($build->{proof_id} // q{}) eq $proof_id && $launcher =~ /\A[0-9a-f]{64}\z/mxs
    && json_text($build->{launchers}) eq json_text([$launcher, $launcher]);
}

sub _check_rows {
  my ($report, $names) = @_;
  my @names = @{$names};
  my $rows = $report->{steps};
  my %expect = (
    start => {generation => 1},
    health => {generation => 1},
    publish => {accepted => 1, writer_closed => 1},
    'read-before' => {exact_match => 1, eose => 1},
    'restart-stop' => {reaped => 1},
    'restart-start' => {generation => 2},
    'restart-health' => {generation => 2},
    'read-after' => {exact_match => 1, eose => 1},
    release => {reaped => 1},
  );
  my %checks = map { $_ => 1 } qw(health read-before restart-health read-after);
  my $first_failure;
  return unless ref $rows eq 'ARRAY' && @{$rows} == @names;
  for my $index (0 .. $#names) {
    my $name = $names[$index];
    my $row = $rows->[$index];
    my $kind = $checks{$name} ? 'check' : 'action';
    return unless ref $row eq 'HASH';
    my %stage = (id => $name, operation => $name, kind => $kind);
    if (defined $first_failure) {
      return unless json_text($row) eq json_text({%stage, status => 'not_run', reason => 'not_reached'});
      next;
    }
    if (($row->{status} // q{}) eq 'passed') {
      return unless json_text($row)
        eq json_text({%stage, status => 'passed', reason => 'observed', evidence => $expect{$name}});
      next;
    }
    return unless json_text({map { $_ => $row->{$_} } qw(id operation kind)}) eq json_text(\%stage);
    return if ($row->{status} // q{}) ne 'failed' || ($report->{verdict} // q{}) ne 'failed';
    $first_failure = $row;
  }
  return $first_failure // 0;
}

1;

=head1 NAME

Overnet::Burner::Workflow::RelayEvidence - interpret a live relay recovery journal

=head1 DESCRIPTION

A summary word is not evidence: replay the ordered observations before
classifying a completed run. No live client is needed to rebuild the report.

=head1 SUBROUTINES/METHODS

=head2 steps

Required operations, including the normal provider restart sequence.

=head2 verdict

Return the report-v1 verdict and class for a completed recovery run.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
