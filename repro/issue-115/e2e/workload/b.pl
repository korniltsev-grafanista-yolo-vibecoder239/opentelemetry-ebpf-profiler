# Perl phase: burn about 50% CPU in p_leaf for $ARGV[0] seconds.
use strict;
use Time::HiRes qw(time sleep);

sub p_leaf {
    my $end = time + shift;
    my $x = 0;
    while (time < $end) { $x += $_ * $_ for 1 .. 200; }
    return $x;
}

my $end = time + ($ARGV[0] // 15);
while (time < $end) {
    p_leaf(0.01);
    sleep(0.01);
}
