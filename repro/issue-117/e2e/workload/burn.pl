# Burns CPU in a Perl sub for $ARGV[0] seconds.
use strict;
use Time::HiRes qw(time);

sub issue117_burn {
    my ($seconds) = @_;
    my $end = time() + $seconds;
    my $n = 0;
    while (time() < $end) {
        $n += $_ * $_ for 1 .. 200;
    }
    return $n;
}

issue117_burn($ARGV[0]);
