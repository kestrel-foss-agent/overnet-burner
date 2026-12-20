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
  my @names = $class->steps;
  my $plan = eval { read_json_file("$directory/workflow-plan.json") };
  return @unknown unless defined $control && $control =~ /\A(?:none|empty-store|observer-unavailable)\z/mxs;
  my $required = {
    workflow_version => 1, provider => 'relay-restart', control => $control,
    steps => [map { {id => $_, operation => $_} } @names],
  };
  return @unknown unless json_text($plan) eq json_text($required);
  my $report = eval { read_json_file("$directory/workflow-report.json") };
  return @unknown unless ref $report eq 'HASH' && ($report->{provider} // q{}) eq 'relay-restart';
  my $rows = $report->{steps};
  return @unknown unless ref $rows eq 'ARRAY' && ($report->{workflow_report_version} // 0) eq '1';
  my %expect = (
    start => {generation => 1}, health => {generation => 1}, publish => {accepted => 1, writer_closed => 1},
    'read-before' => {exact_match => 1, eose => 1}, 'restart-stop' => {reaped => 1},
    'restart-start' => {generation => 2}, 'restart-health' => {generation => 2},
    'read-after' => {exact_match => 1, eose => 1}, release => {reaped => 1},
  );
  for my $index (0 .. $#names) {
    my $row = $rows->[$index];
    my $name = $names[$index];
    return @unknown unless ref $row eq 'HASH' && ($row->{operation} // q{}) eq $name;
    if (($row->{status} // q{}) eq 'failed') {
      return ('orchestration_failed', 'orchestration') if ($row->{reason} // q{}) eq 'provider_error';
      # Preserve the explicit failure in the stage journal. Only a completed
      # negative read AFTER every positive baseline/restart step is loss.
      return qw(resilience_failed resilience)
        if $name eq 'read-after' && ($row->{reason} // q{}) eq 'condition_not_met'
        && json_text($row->{evidence}) eq json_text({eose => 1, exact_match => 0});
      return @unknown;
    }
    return @unknown unless ($row->{status} // q{}) eq 'passed' && json_text($row->{evidence}) eq json_text($expect{$name});
  }
  return @unknown unless @{$rows} == @names && ($report->{verdict} // q{}) eq 'passed' && $control eq 'none';
  my $build = eval { read_json_file("$directory/relay-build.json") };
  return @unknown unless ref $build eq 'HASH' && ($build->{launcher_sha256} // q{}) =~ /\A[0-9a-f]{64}\z/mxs;
  my $cleanup = eval { read_json_file("$directory/relay-cleanup.json") };
  return @unknown unless json_text($cleanup) eq json_text({owned_processes => 0, private_fixture_removed => 1});
  return qw(resilience_passed resilience);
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
