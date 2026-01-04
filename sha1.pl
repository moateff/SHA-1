#!/usr/bin/perl
use strict;
use warnings;

# Helper functions

sub rotl {
    my ($x, $n) = @_;
    return (($x << $n) | ($x >> (32 - $n))) & 0xFFFFFFFF;
}

sub f {
    my ($t, $b, $c, $d) = @_;
    return ($t < 20) ? (($b & $c) | ((~$b) & $d)) :
           ($t < 40) ? ($b ^ $c ^ $d) :
           ($t < 60) ? (($b & $c) | ($b & $d) | ($c & $d)) :
                       ($b ^ $c ^ $d);
}

sub k {
    my ($t) = @_;
    return ($t < 20) ? 0x5A827999 :
           ($t < 40) ? 0x6ED9EBA1 :
           ($t < 60) ? 0x8F1BBCDC :
                       0xCA62C1D6;
}

# SHA-1 core

sub sha1 {
    my ($msg) = @_;

    my $bit_len = length($msg) * 8;

    # Padding
    $msg .= chr(0x80);
    $msg .= chr(0x00) while ((length($msg) * 8) % 512 != 448);
    $msg .= pack("Q>", $bit_len);

    # Initial hash values
    my ($h0, $h1, $h2, $h3, $h4) = (
        0x67452301,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0
    );

    for (my $i = 0; $i < length($msg); $i += 64) {
        my @w;
        my $chunk = substr($msg, $i, 64);

        for my $j (0..15) {
            $w[$j] = unpack("N", substr($chunk, $j * 4, 4));
        }

        for my $j (16..79) {
            $w[$j] = rotl($w[$j-3] ^ $w[$j-8] ^ $w[$j-14] ^ $w[$j-16], 1);
        }

        my ($a, $b, $c, $d, $e) = ($h0, $h1, $h2, $h3, $h4);

        for my $t (0..79) {
            my $temp = (
                rotl($a, 5) +
                f($t, $b, $c, $d) +
                $e +
                $w[$t] +
                k($t)
            ) & 0xFFFFFFFF;

            $e = $d;
            $d = $c;
            $c = rotl($b, 30);
            $b = $a;
            $a = $temp;
        }

        $h0 = ($h0 + $a) & 0xFFFFFFFF;
        $h1 = ($h1 + $b) & 0xFFFFFFFF;
        $h2 = ($h2 + $c) & 0xFFFFFFFF;
        $h3 = ($h3 + $d) & 0xFFFFFFFF;
        $h4 = ($h4 + $e) & 0xFFFFFFFF;
    }

    return sprintf("%08x%08x%08x%08x%08x", $h0, $h1, $h2, $h3, $h4);
}

# User input

my $input;

if (@ARGV) {
    $input = join " ", @ARGV;
} else {
    print "Enter text to hash: ";
    chomp($input = <STDIN>);
}

print sha1($input), "\n";
