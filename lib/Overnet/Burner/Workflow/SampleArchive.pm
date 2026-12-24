package Overnet::Burner::Workflow::SampleArchive;

use strictures 2;

use File::Copy qw(copy);
use File::Spec;

use Overnet::Burner::Util qw(read_file write_file);

our $VERSION = '0.001';

sub operations {
    return {
        seed                      => [action => \&_seed,    []],
        backup                    => [action => \&_backup,  []],
        restore                   => [action => \&_restore, []],
        'restored-matches-source' => [check  => \&_matches, [qw(source_bytes restored_bytes bytes_equal)]],
    };
}

sub _seed {
    my ($state) = @_;
    return {pass => write_file(File::Spec->catfile($state, 'source'), "synthetic club guide\n")};
}

sub _backup {
    my ($state) = @_;
    return {pass => copy(File::Spec->catfile($state, 'source'), File::Spec->catfile($state, 'backup')) ? 1 : 0};
}

sub _restore {
    my ($state) = @_;
    return {pass => copy(File::Spec->catfile($state, 'backup'), File::Spec->catfile($state, 'restored')) ? 1 : 0};
}

sub _matches {
    my ($state)  = @_;
    my $source   = File::Spec->catfile($state, 'source');
    my $restored = File::Spec->catfile($state, 'restored');
    return if !-f $source;
    my $before = read_file($source);
    my $after  = -f $restored                        ? read_file($restored) : undef;
    my $equal  = defined $after && $before eq $after ? 1                    : 0;
    return {
        pass           => $equal,
        source_bytes   => length($before),
        restored_bytes => defined $after ? length($after) : 0,
        bytes_equal    => $equal
    };
}

1;

=head1 NAME

Overnet::Burner::Workflow::SampleArchive - local synthetic archive fixture

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $ops = Overnet::Burner::Workflow::SampleArchive->operations;

=head1 DESCRIPTION

Models a backup and restore of public sample bytes in a temporary directory.

=head1 SUBROUTINES/METHODS

=head2 operations

Return the fixed operation table for this provider.

=head1 DIAGNOSTICS

A missing source yields no observation; a missing or differing restoration fails the check.

=head1 CONFIGURATION AND ENVIRONMENT

File names and synthetic content are fixed; no paths or commands are accepted.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

None known.

=head1 BUGS AND LIMITATIONS

This fixture does not test an Overnet service.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
