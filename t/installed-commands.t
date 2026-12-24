use strictures 2;

use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use Test2::V0;

# A relocated command must honor its interpreter's module search path, even
# if a stale library tree happens to exist beside the executable directory.
my $stage = tempdir(CLEANUP => 1);
make_path("$stage/bin", "$stage/lib/Overnet/Burner/Adversary");
for my $module (qw(Compare WorkerCommand Adversary/Profile Adversary/Server)) {
    open my $pm, '>', "$stage/lib/Overnet/Burner/$module.pm" or die $!;
    print {$pm} "die 'loaded stale library beside executable';\n" or die $!;
    close $pm                                                     or die $!;
}
for my $name (qw(overnet-burner overnet-burner-worker overnet-burner-adversary-replay overnet-burner-adversary-server))
{
    copy("$Bin/../bin/$name", "$stage/bin/$name") or die $!;
    is system($^X, "-I$Bin/../lib", '-c', "$stage/bin/$name"), 0, "$name loads the configured modules";
}
done_testing;
