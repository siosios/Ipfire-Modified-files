#!/usr/bin/perl
###############################################################################
# ipfire_security_monitor - custom_blocklist.cgi - Version : 2.4.0 #
# #
# Management of the custom IPFire blocklist #
# (/var/ipfire/fwlogs/custom_blocklist.conf) with: #
# - official IPFire structure and theme (header.pl); #
# - flag and country of each IP (Location::Functions); #
# - NATURE OF BLOCKING: ipset ipblocklist lists containing the IP #
# (exact match or by CIDR subnet); #
# - IDS STATUS (ids.cgi page): active IDS whitelist #
# (/var/ipfire/suricata/ignored) or IDS rule that blocked the IP #
# ("blocked" alerts from /var/log/suricata/eve.json); #
# - FIREWALL RULE: first active rule of #
# /var/ipfire/firewall/{input,config,outgoing} matching the IP; #
# BLOCKING BY LOCATION (firewall/locationblock) and literal #
# presence in the DNS Firewall (dns/) reported in the table; #
# - actions: add, enable/disable (toggle), remove; #
# - reading GET parameters (official Header::getcgihash ignores #
# non-POST requests, as observed in connections_v2.cgi); #
# - referer verification (anti-CSRF, same logic as getcgihash); #
# - strict validation of the IP and the action; #
# - REAL BLOCKING ACROSS THE WHOLE NETWORK: one custom host #
# "cb-<ip>" (/32) per active IP in fwhosts/customhosts, all #
# members of the "CustomBlocklist" host group (customgroups), #
# referenced by FOUR fixed DROP rules only (one per direction) #
# in firewall/{input,config,outgoing} with the remark #
# "CustomBlocklist"; old per-IP rules are purged automatically, #
# then the firewall is reloaded: entry to IPFire, exit from #
# IPFire, transit to the IP and transit from the IP; #
# - protection: a local IP (LAN, Wi-Fi, DMZ, firewall or #
# private RFC1918 range) cannot be added, an alert is displayed; #
# - referer verification tolerant of the port (the IPFire web #
# interface often listens on a non-standard port, e.g. 444; #
# otherwise all actions were refused). #
# #
# Link from connections_v2.cgi: ?action=add|toggle&ip=x.x.x.x #
# &back=/cgi-bin/connections_v2.cgi #
###############################################################################
use strict;
require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/location-functions.pl";
my $swroot = '/var/ipfire';
my $custom_blocklist_file = "$swroot/fwlogs/custom_blocklist.conf";
my $local_blocked_hosts = "$swroot/firewall/local-blocked-hosts";
# --- Reading parameters (GET or POST) with URL decoding -----------------------
sub read_cgi_params {
    my %params = ();
    my $raw = '';
    if (defined $ENV{'REQUEST_METHOD'} && $ENV{'REQUEST_METHOD'} eq 'POST') {
        my $len = $ENV{'CONTENT_LENGTH'} || 0;
        read(STDIN, $raw, $len) if ($len > 0);
    } elsif (defined $ENV{'QUERY_STRING'}) {
        $raw = $ENV{'QUERY_STRING'};
    }
    foreach my $pair (split(/&/, $raw)) {
        my ($key, $val) = split(/=/, $pair, 2);
        next unless (defined $key && $key =~ /^[a-z]+$/);
        next unless (defined $val);
        $val =~ tr/+/ /;
        $val =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        $params{$key} = $val;
    }
    return %params;
}
# --- HTML escaping (anti-XSS) -----------------------------------------------
sub esc($) {
    my ($s) = @_;
    return '' unless (defined $s);
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}
sub is_valid_ip {
    my ($ip) = @_;
    return 0 unless (defined $ip && $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    return (($1 <= 255) && ($2 <= 255) && ($3 <= 255) && ($4 <= 255));
}
# --- Local IP? (LAN, Wi-Fi, DMZ, firewall, private ranges) --------------------
# A local IP must never be blockable: it would cut off access to the
# network or to the firewall itself.
sub is_local_ip {
    my ($ip) = @_;
    return 1 unless (is_valid_ip($ip));
    # Loopback, unspecified, link-local, private ranges (RFC1918),
    # multicast and broadcast.
    return 1 if ($ip =~ /^(127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|22[4-9]\.|23[0-9]\.|255\.)/);
    # Actual GREEN/BLUE/ORANGE zones and firewall addresses.
    return (zone_of($ip) ne 'internet');
}
# --- Referer verification (anti-CSRF, official getcgihash logic) -------------
sub referer_ok {
    my $referer = $ENV{'HTTP_REFERER'} || '';
    my $server = $ENV{'SERVER_NAME'} || $ENV{'HTTP_HOST'} || '';
    return 1 if ($referer eq '' || $server eq '');
    $referer =~ m{^https?\://([^/]+)};
    my $ref_host = $1 // '';
    # The port is ignored on both sides: the IPFire interface often
    # listens on a non-standard port (e.g. 444) and HTTP_REFERER then
    # contains host:port whereas SERVER_NAME has no port.
    $ref_host =~ s/:\d+$//;
    (my $srv_host = $server) =~ s/:\d+$//;
    return (lc($ref_host) eq lc($srv_host));
}
# --- Membership in a CIDR network --------------------------------------------
sub ip_in_net($$) {
    my ($ip, $net) = @_;
    my ($base, $bits) = split('/', $net);
    return 0 unless (defined $bits && $bits =~ /^\d+$/ && $bits <= 32);
    my @o = split(/\./, $ip);
    my @b = split(/\./, $base);
    return 0 unless (@o == 4 && @b == 4);
    my $num_o = ($o[0]<<24)+($o[1]<<16)+($o[2]<<8)+$o[3];
    my $num_b = ($b[0]<<24)+($b[1]<<16)+($b[2]<<8)+$b[3];
    my $mask = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
    return (($num_o & $mask) == ($num_b & $mask));
}
# --- ipset ipblocklist lists in memory ---------------------------------------
# Key = IP or CIDR network, value = ipset name.
my %ipset_entries = ();
sub load_ipsets {
    return unless (-e "$swroot/ipblocklist/sources");
    my @sets = ();
    eval {
        open(my $fh, '<', "$swroot/ipblocklist/sources") or die "open";
        while (<$fh>) {
            chomp;
            my ($name) = split(/\|/, $_);
            push(@sets, $name) if ($name =~ /^[A-Za-z0-9._-]+$/);
        }
        close($fh);
    };
    foreach my $set (@sets) {
        eval {
            open(my $ph, "-|", "/usr/sbin/ipset", "list", $set, "2>/dev/null") or die "ipset";
            while (<$ph>) {
                if (/^(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?)\s*$/) {
                    $ipset_entries{$1} = $set;
                }
            }
            close($ph);
        };
    }
}
# ipset lists containing an IP (exact or by subnet).
sub ipset_matches($) {
    my ($ip) = @_;
    my @found = ();
    if (exists $ipset_entries{$ip}) {
        push(@found, $ipset_entries{$ip});
    }
    foreach my $entry (keys %ipset_entries) {
        next unless ($entry =~ m{/});
        next if (grep { $_ eq $ipset_entries{$entry} } @found);
        push(@found, $ipset_entries{$entry}) if (ip_in_net($ip, $entry));
    }
    return @found;
}
# --- IDS lists (ids.cgi page / Suricata) -------------------------------------
# IDS whitelist: /var/ipfire/suricata/ignored (readhasharray format:
# id,address,remark,status ; address = IP or CIDR subnet).
# Only 'enabled' entries are taken into account (as on the ids.cgi page).
my %ids_whitelist = (); # address -> [remark, status]
sub load_ids_whitelist {
    my $file = "$swroot/suricata/ignored";
    return unless (-e $file);
    eval {
        open(my $fh, '<', $file) or die "open";
        while (<$fh>) {
            chomp;
            next if ($_ eq '');
            my @fields = split(/\,/, $_);
            my ($addr, $remark, $status) = ($fields[1], $fields[2], $fields[3]);
            next unless ($addr && $addr =~ /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/);
            $ids_whitelist{$addr} = [$remark // '', $status // 'enabled'];
        }
        close($fh);
    };
}
# IPs blocked by the IDS: 'blocked' action alerts in the log
# Suricata eve.json ; ip -> rule name (signature).
my %ids_blocked = (); # ip -> signature
sub load_ids_blocked {
    my $file = '/var/log/suricata/eve.json';
    return unless (-e $file);
    eval {
        open(my $fh, '<', $file) or die "open";
        my $count = 0;
        while (<$fh>) {
            last if ($count++ > 100000);
            next unless (/"action"\s*:\s*"blocked"/);
            my ($src) = /"src_ip"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"/;
            my ($dst) = /"dest_ip"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"/;
            my ($sig) = /"signature"\s*:\s*"([^"]*)"/;
            $sig = '' unless (defined $sig);
            $ids_blocked{$src} = $sig if ($src);
            $ids_blocked{$dst} = $sig if ($dst);
        }
        close($fh);
    };
}
# IDS information for an IP: active whitelist or blocking rule.
sub ids_info_of($) {
    my ($ip) = @_;
    return '' unless ($ip);
    foreach my $addr (keys %ids_whitelist) {
        my ($remark, $status) = @{$ids_whitelist{$addr}};
        next unless ($status eq 'enabled');
        if ($addr eq $ip || ($addr =~ m{/} && ip_in_net($ip, $addr))) {
            return "IDS whitelist" . (($remark ne '') ? " ($remark)" : '');
        }
    }
    if (exists $ids_blocked{$ip}) {
        my $sig = $ids_blocked{$ip};
        return "Blocked by IDS" . (($sig ne '') ? " ($sig)" : '');
    }
    return '';
}
# --- ADDED: IPFire zone of an address (GREEN/BLUE/ORANGE via settings) -------
sub zone_of {
    my ($ip) = @_;
    return 'internet' unless (defined $ip && $ip =~ /^\d{1,3}(?:\.\d{1,3}){3}$/);
    my %eth = ();
    &General::readhash("$swroot/ethernet/settings", \%eth);
    my $dotted_mask_to_bits = sub {
        my ($mask) = @_;
        my @m = split(/\./, $mask);
        return -1 unless (@m == 4);
        my $num = ($m[0]<<24)+($m[1]<<16)+($m[2]<<8)+$m[3];
        my $bits = 0;
        for (my $i = 31; $i >= 0; $i--) {
            last unless ($num & (1 << $i));
            $bits++;
        }
        return $bits;
    };
    foreach my $zone (['GREEN', 'lan'], ['BLUE', 'wifi'], ['ORANGE', 'dmz']) {
        my ($pfx, $zname) = @{$zone};
        my $addr = $eth{"${pfx}_ADDRESS"};
        my $net = $eth{"${pfx}_NETADDRESS"};
        my $mask = $eth{"${pfx}_NETMASK"};
        next unless (defined $addr && defined $net && defined $mask);
        return 'fw' if ($ip eq $addr);
        my $bits = $dotted_mask_to_bits->($mask);
        next if ($bits < 0);
        return $zname if (ip_in_net($ip, "$net/$bits"));
    }
    return 'internet';
}
# --- ADDED: firewall (firewall.cgi rules), location and DNS Firewall ---------
# Firewall rules: /var/ipfire/firewall/{input,config,outgoing}
# Format B (with chain): id,ACTION,CHAIN,ACTIVE,src_type,src,tgt_type,tgt,...
# Format A (without chain): id,ACTION,ACTIVE,src_type,src,tgt_type,tgt,...
# Name resolution: fwhosts/customnetworks (name,network,mask) and
# fwhosts/customhosts (name,type,address).
my %fw_custom_networks = (); # name -> network/mask (CIDR or dotted mask)
my %fw_custom_hosts = ();    # name -> IP or IP/mask
my %fw_groups = ();          # group name -> [ [member, type], ... ]
sub load_fw_hosts {
    my $file = "${General::swroot}/fwhosts/customnetworks";
    if (-e $file) {
        eval {
            open(my $fh, '<', $file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                shift(@f) if (@f >= 4 && $f[0] =~ /^\d+$/);
                next unless (@f >= 3 && $f[0] ne '');
                $fw_custom_networks{$f[0]} = "$f[1]/$f[2]" if ($f[1] =~ /^\d/);
            }
            close($fh);
        };
    }
    $file = "${General::swroot}/fwhosts/customhosts";
    if (-e $file) {
        eval {
            open(my $fh, '<', $file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                shift(@f) if (@f >= 4 && $f[0] =~ /^\d+$/);
                next unless (@f >= 3 && $f[0] ne '');
                $fw_custom_hosts{$f[0]} = $f[2] if ($f[1] eq 'ip' && $f[2] =~ /^\d/);
            }
            close($fh);
        };
    }
    # Host groups (customgroups: id?,grpname,remark,member,type).
    $file = "${General::swroot}/fwhosts/customgroups";
    if (-e $file) {
        eval {
            open(my $fh, '<', $file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                shift(@f) if (@f >= 4 && $f[0] =~ /^\d+$/);
                next unless (@f >= 4 && $f[0] ne '' && $f[2] ne '');
                push(@{$fw_groups{$f[0]}}, [ $f[2], $f[3] ]);
            }
            close($fh);
        };
    }
}
# Loaded rules: [action, active, chain, src_type, src, tgt_type, tgt, proto, remark]
my @fw_rules = ();
sub load_fw_rules {
    my @files = ("${General::swroot}/firewall/input", "${General::swroot}/firewall/config", "${General::swroot}/firewall/outgoing");
    foreach my $file (@files) {
        next unless (-e $file);
        eval {
            open(my $fh, '<', $file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                next unless (@f >= 7);
                my $action = $f[1] // '';
                next unless ($action =~ /^(ACCEPT|DROP|REJECT)$/);
                my ($active, $chain, $si, $pi, $ri);
                if ($f[2] =~ /^(INPUTFW|FORWARDFW|OUTGOINGFW)$/) {
                    # Format B: chain in position 2
                    $active = $f[3]; $chain = $f[2];
                    $si = 4; $pi = 9; $ri = 17;
                } else {
                    # Format A: active in position 2
                    $active = $f[2]; $chain = '';
                    $si = 3; $pi = 8; $ri = 16;
                }
                # Remark: last textual field of the line (scan backwards);
                # numeric fields and ON/OFF indicators are ignored.
                my $remark = '';
                for (my $i = $#f; $i > 10; $i--) {
                    if (defined $f[$i] && $f[$i] ne '' && $f[$i] =~ /[A-Za-z]{3}/ && $f[$i] !~ /^(ON|OFF|ACCEPT|DROP|REJECT|TCP|UDP|ICMP|IGMP|ALL|AUTO|dnat|snat|second|minute|hour|day|RED|GREEN|BLUE|ORANGE|IPFire|VPN)$/) {
                        $remark = $f[$i];
                        last;
                    }
                }
                push(@fw_rules, [$action, $active, $chain, $f[$si], $f[$si+1], $f[$si+2], $f[$si+3], $f[$pi], $remark]);
            }
            close($fh);
        };
    }
}
# Converts a dotted mask (255.255.255.0) to prefix length.
sub fw_mask_to_prefix {
    my ($mask) = @_;
    my $bits = 0;
    foreach my $o (split(/\./, $mask)) {
        my $v = ($o == 255) ? 8 : ($o == 254) ? 7 : ($o == 252) ? 6 : ($o == 248) ? 5 :
                ($o == 240) ? 4 : ($o == 224) ? 3 : ($o == 192) ? 2 : ($o == 128) ? 1 :
                ($o == 0) ? 0 : -1;
        return -1 if ($v < 0);
        $bits += $v;
    }
    return $bits;
}
# Does the network (IP alone, IP/CIDR or IP/dotted mask) contain the IP?
sub fw_net_matches {
    my ($net, $ip) = @_;
    return 0 unless ($net && $ip);
    if ($net =~ /^(\d{1,3}(?:\.\d{1,3}){3})$/) {
        return ($1 eq $ip);
    }
    if ($net =~ /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/) {
        return ip_in_net($ip, $net);
    }
    if ($net =~ /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,3}(?:\.\d{1,3}){3})$/) {
        my $prefix = fw_mask_to_prefix($2);
        return ($prefix >= 0) ? ip_in_net($ip, "$1/$prefix") : 0;
    }
    return 0;
}
# Does a side of the rule match the IP?
# (ALL, direct IP/CIDR, zone, network, host or custom group)
sub fw_side_matches {
    my ($type, $val, $ip) = @_;
    return 1 if (defined $val && $val eq 'ALL');
    return 0 unless ($ip && defined $val && $val ne '');
    # Direct IP or subnet (CIDR or dotted mask)
    return fw_net_matches($val, $ip)
        if ($val =~ /^\d{1,3}(?:\.\d{1,3}){3}(?:\/(?:\d{1,2}|\d{1,3}(?:\.\d{1,3}){3}))?$/);
    # Standard zones
    if ($type =~ /std_net/ || $type =~ /std_host/) {
        my %zmap = ('GREEN' => 'lan', 'BLUE' => 'wifi', 'ORANGE' => 'dmz', 'RED' => 'internet', 'IPFire' => 'fw');
        return 1 if ($val eq 'ALL');
        return (zone_of($ip) eq $zmap{$val}) if (exists $zmap{$val});
        if ($val =~ /IPsec|VPN/i) { return (zone_of($ip) eq 'vpn'); }
        if ($val =~ /OpenVPN/i) { return (zone_of($ip) eq 'openvpn'); }
        if ($val =~ /WireGuard/i) { return (zone_of($ip) eq 'wireguard'); }
        return 0;
    }
    # Custom networks and hosts
    if ($type =~ /cust_net/ && exists $fw_custom_networks{$val}) {
        return fw_net_matches($fw_custom_networks{$val}, $ip);
    }
    if ($type =~ /cust_host/ && exists $fw_custom_hosts{$val}) {
        return fw_net_matches($fw_custom_hosts{$val}, $ip);
    }
    # Custom host groups (fwhosts/customgroups)
    if ($type =~ /cust_grp/ && exists $fw_groups{$val}) {
        foreach my $m (@{$fw_groups{$val}}) {
            my ($mname, $mtype) = @{$m};
            next unless (defined $mname && $mname ne '');
            if ($mtype eq 'Custom Host' && exists $fw_custom_hosts{$mname}) {
                return 1 if (fw_net_matches($fw_custom_hosts{$mname}, $ip));
            } elsif ($mtype eq 'Custom Network' && exists $fw_custom_networks{$mname}) {
                return 1 if (fw_net_matches($fw_custom_networks{$mname}, $ip));
            } elsif ($mtype eq 'Standard Network') {
                my %zmap = ('GREEN' => 'lan', 'BLUE' => 'wifi', 'ORANGE' => 'dmz', 'RED' => 'internet', 'IPFire' => 'fw');
                return 1 if ($mname eq 'ALL' || (exists $zmap{$mname} && zone_of($ip) eq $zmap{$mname}));
            }
        }
        return 0;
    }
    return 0;
}
# First active rule matching a source/destination pair
# (heuristic: order of files input, config, outgoing).
sub fw_rule_info {
    my ($sip, $dip, $proto) = @_;
    return '' unless (@fw_rules);
    foreach my $r (@fw_rules) {
        next unless ($r->[1] eq 'ON');
        my $prot = $r->[7];
        next if ($prot ne '' && $prot ne 'ALL' && $proto ne '' && uc($prot) ne $proto);
        next unless (fw_side_matches($r->[3], $r->[4], $sip));
        next unless (fw_side_matches($r->[5], $r->[6], $dip));
        my $txt = $r->[0];
        $txt .= " ($r->[8])" if (defined $r->[8] && $r->[8] ne '');
        $txt .= " [$r->[2]]" if ($r->[2] ne '');
        return $txt;
    }
    return '';
}
# First active rule whose source OR destination matches the IP.
sub fw_rule_for_ip {
    my ($ip) = @_;
    return '' unless (@fw_rules && $ip);
    foreach my $r (@fw_rules) {
        next unless ($r->[1] eq 'ON');
        if (fw_side_matches($r->[3], $r->[4], $ip) ||
            fw_side_matches($r->[5], $r->[6], $ip)) {
            my $txt = $r->[0];
            $txt .= " ($r->[8])" if (defined $r->[8] && $r->[8] ne '');
            $txt .= " [$r->[2]]" if ($r->[2] ne '');
            return $txt;
        }
    }
    return '';
}
# --- ADDED: blocking by location (location-block.cgi) -------------------------
# /var/ipfire/firewall/locationblock: LOCATIONBLOCK_ENABLED=on and <COUNTRY>=on
my %locblock = ();
sub load_locationblock {
    my $file = "${General::swroot}/firewall/locationblock";
    return unless (-e $file);
    eval {
        open(my $fh, '<', $file) or die "open";
        while (<$fh>) {
            chomp;
            my ($key, $val) = split(/=/, $_, 2);
            next unless (defined $key && defined $val);
            $locblock{$key} = $val;
        }
        close($fh);
    };
}
sub location_info_of {
    my ($ip) = @_;
    return '' unless ($ip && ($locblock{'LOCATIONBLOCK_ENABLED'} // '') eq 'on');
    my $cc = eval { &Location::Functions::lookup_country_code($ip); } || '';
    return '' unless ($cc ne '' && ($locblock{$cc} // '') eq 'on');
    return "Location: blocked country ($cc)";
}
# --- ADDED: DNS Firewall (dnsbl.cgi) -----------------------------------------
# The DNS Firewall blocks domains; we check the literal presence of
# the IP in the DNS Firewall files.
my %dnsfw_ips = ();
my $dnsfw_enabled = 0;
sub load_dnsfw {
    my $file = "${General::swroot}/dns/dnsbl";
    if (-e $file) {
        eval {
            open(my $fh, '<', $file) or die "open";
            while (<$fh>) {
                chomp;
                my ($key, $val) = split(/=/, $_, 2);
                $dnsfw_enabled = 1 if ($key eq 'DNSBL_ENABLED' && $val eq 'on');
            }
            close($fh);
        };
    }
    foreach my $f ("${General::swroot}/dns/dnsbl.json", "${General::swroot}/dns/custom_domains") {
        next unless (-e $f);
        eval {
            open(my $fh, '<', $f) or die "open";
            while (<$fh>) {
                if (/(\d{1,3}(?:\.\d{1,3}){3})/) {
                    $dnsfw_ips{$1} = 1;
                }
            }
            close($fh);
        };
    }
}
sub dnsfw_info_of {
    my ($ip) = @_;
    return '' unless ($ip && $dnsfw_enabled && exists $dnsfw_ips{$ip});
    return "DNS Firewall";
}

load_fw_hosts();
load_fw_rules();
load_locationblock();
load_dnsfw();

# --- Create file if missing --------------------------------------------------
unless (-e $custom_blocklist_file) {
    open(my $fh, '>', $custom_blocklist_file);
    close($fh);
}
# --- REAL BLOCKING: CustomBlocklist host group + 4 fixed rules ---------------
# Active IPs are grouped into a host group "CustomBlocklist"
# (visible in the firewall groups page): one "cb-<ip>" host (/32)
# per active IP in customhosts, one member per IP in customgroups.
# FOUR fixed DROP rules only (one per direction) reference this group
# (cust_grp_src / cust_grp_tgt) with the remark "CustomBlocklist":
# 1. INPUTFW: source = group -> IPFire (incoming);
# 2. OUTGOINGFW: IPFire -> destination = group (outgoing);
# 3. FORWARDFW: source = group -> all destinations (transit);
# 4. FORWARDFW: all sources -> destination = group (transit).
# Old per-IP rules (remark "CustomBlocklist <ip>") are purged
# automatically on each synchronization, then the firewall is reloaded.
# The local-blocked-hosts file is still written for compatibility.
my $fw_tag = 'CustomBlocklist';
my $fw_grp = 'CustomBlocklist';
my $fw_grpm = 'Custom blocklist';
sub fw_rule_line {
    # Line in official format (writehasharray: id + 38 fields, 0-37).
    my ($id, $chain, $src_type, $src, $tgt_type, $tgt, $remark) = @_;
    my @f = ('') x 38;
    $f[0] = 'DROP';   # action
    $f[1] = $chain;   # chain
    $f[2] = 'ON';     # rule active
    $f[3] = $src_type;# source type
    $f[4] = $src;     # source
    $f[5] = $tgt_type;# destination type
    $f[6] = $tgt;     # destination
    $f[16] = $remark; # remark
    $f[26] = '00:00'; # start time
    $f[27] = '00:00'; # end time
    $f[29] = 'AUTO';  # NAT (default value, disabled)
    $f[31] = 'dnat';
    $f[36] = 'second';
    return join(',', $id, @f);
}
# Custom host name representing an IP (cb-1-2-3-4).
sub fw_host_name_of_ip {
    my ($ip) = @_;
    my $n = $ip;
    $n =~ s/\./-/g;
    return "cb-$n";
}
# Atomic write of a list of lines to a file (LF, no CR).
sub rewrite_file_list {
    my ($file, @lines) = @_;
    eval {
        open(my $fh, '>', $file) or die "open";
        print $fh join("\n", @lines) . "\n" if (@lines);
        close($fh);
    };
}
sub sync_with_firewall {
    # 1. Active IPs of the custom blocklist.
    my @active_ips = ();
    if (-e $custom_blocklist_file) {
        eval {
            open(my $fh_read, '<', $custom_blocklist_file) or die "open";
            while (<$fh_read>) {
                chomp;
                next if ($_ eq '');
                my ($ip, $date, $status) = split(/\|/, $_);
                push(@active_ips, $ip) if ($status eq '1');
            }
            close($fh_read);
        };
    }
    # 2. local-blocked-hosts file kept (compatibility).
    eval {
        open(my $fh_write, '>', $local_blocked_hosts) or die "open";
        print $fh_write "# Custom Blocklist - Generated by IPFire\n";
        print $fh_write "# Do not edit manually\n";
        print $fh_write join("\n", @active_ips) . "\n" if (@active_ips);
        close($fh_write);
    };
    # 3. custom hosts: purge managed hosts then one cb-<ip> (/32)
    # per active IP (customhosts format: id,name,ip,<IP>/255.255.255.255,remark).
    my $ch_file = "$swroot/fwhosts/customhosts";
    my @ch_lines = ();
    my $ch_maxid = 0;
    if (-e $ch_file) {
        eval {
            open(my $fh, '<', $ch_file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                next if (defined $f[-1] && $f[-1] eq $fw_tag); # hosts managed by this script
                next if (@f >= 2 && defined $f[1] && $f[1] =~ /^cb-\d{1,3}(-\d{1,3}){3}$/);
                push(@ch_lines, $_);
                my ($id) = split(/,/, $_, 2);
                $ch_maxid = $id if (defined $id && $id =~ /^\d+$/ && $id > $ch_maxid);
            }
            close($fh);
        };
    }
    foreach my $ip (@active_ips) {
        $ch_maxid++;
        push(@ch_lines, join(',', $ch_maxid, fw_host_name_of_ip($ip), 'ip', "$ip/255.255.255.255", $fw_tag));
    }
    rewrite_file_list($ch_file, @ch_lines);
    # 4. CustomBlocklist host group: purge then one member per active IP
    # (customgroups format: id,grpname,remark,member,type).
    my $cg_file = "$swroot/fwhosts/customgroups";
    my @cg_lines = ();
    my $cg_maxid = 0;
    if (-e $cg_file) {
        eval {
            open(my $fh, '<', $cg_file) or die "open";
            while (<$fh>) {
                chomp;
                next if ($_ eq '');
                my @f = split(/\,/, $_);
                next if (@f >= 2 && defined $f[1] && $f[1] eq $fw_grp); # members managed by this script
                push(@cg_lines, $_);
                my ($id) = split(/,/, $_, 2);
                $cg_maxid = $id if (defined $id && $id =~ /^\d+$/ && $id > $cg_maxid);
            }
            close($fh);
        };
    }
    foreach my $ip (@active_ips) {
        $cg_maxid++;
        push(@cg_lines, join(',', $cg_maxid, $fw_grp, $fw_grpm, fw_host_name_of_ip($ip), 'Custom Host'));
    }
    rewrite_file_list($cg_file, @cg_lines);
    # 5. firewall rules: purge of ALL marked lines (old per-IP rules
    # 'CustomBlocklist <ip>' and group rules) then rewrite of the
    # FOUR fixed rules.
    my %fw_files = (
        'INPUTFW'    => "$swroot/firewall/input",
        'FORWARDFW'  => "$swroot/firewall/config",
        'OUTGOINGFW' => "$swroot/firewall/outgoing",
    );
    foreach my $chain (sort keys %fw_files) {
        my $file = $fw_files{$chain};
        my @lines = ();
        my $maxid = 0;
        if (-e $file) {
            eval {
                open(my $fh, '<', $file) or die "open";
                while (<$fh>) {
                    chomp;
                    next if ($_ eq '');
                    next if (/(^|,)\Q$fw_tag\E(,| |$)/); # rules managed by this script
                    push(@lines, $_);
                    my ($id) = split(/,/, $_, 2);
                    $maxid = $id if (defined $id && $id =~ /^\d+$/ && $id > $maxid);
                }
                close($fh);
            };
        }
        if (@active_ips) {
            my @to_add;
            if ($chain eq 'INPUTFW') {
                @to_add = (['cust_grp_src', $fw_grp, 'ipfire', 'ALL']);
            } elsif ($chain eq 'OUTGOINGFW') {
                @to_add = (['ipfire_src', 'ALL', 'cust_grp_tgt', $fw_grp]);
            } else {
                @to_add = (
                    ['cust_grp_src', $fw_grp, 'std_net_tgt', 'ALL'],
                    ['std_net_src', 'ALL', 'cust_grp_tgt', $fw_grp],
                );
            }
            foreach my $r (@to_add) {
                $maxid++;
                push(@lines, fw_rule_line($maxid, $chain, $r->[0], $r->[1], $r->[2], $r->[3], $fw_tag));
            }
        }
        rewrite_file_list($file, @lines);
    }
    # 6. Reloading the firewall.
    system("/etc/init.d/firewall restart >/dev/null 2>&1");
}
# --- Actions -----------------------------------------------------------------
my %params = read_cgi_params();
my $action = (defined $params{'action'} && $params{'action'} =~ /^(add|toggle|remove)$/) ? $params{'action'} : '';
my $ip_param = (defined $params{'ip'} && is_valid_ip($params{'ip'})) ? $params{'ip'} : '';
my $back = (defined $params{'back'} && $params{'back'} =~ m{^/[A-Za-z0-9._/?=&%:.-]+$}) ? $params{'back'} : '';
# A local IP cannot be added: alert, no save.
my $alert = '';
if ($action eq 'add' && $ip_param ne '' && is_local_ip($ip_param)) {
    $alert = "The IP address $ip_param is local (LAN, Wi-Fi, DMZ or firewall): it cannot be added to the blocklist.";
    $action = '';
    $ip_param = '';
}
# Local referer required for any action (anti-CSRF).
if ($action ne '' && !referer_ok()) {
    &action_refused();
}
if ($action eq 'add' && $ip_param ne '') {
    # Add; if the IP already exists, it is re-enabled with a new date.
    my $found = 0;
    my @lines = ();
    eval {
        open(my $fh, '<', $custom_blocklist_file) or die "open";
        while (<$fh>) {
            chomp;
            my ($current_ip) = split(/\|/, $_);
            if (defined $current_ip && $current_ip eq $ip_param) {
                push(@lines, "$ip_param|" . scalar(localtime()) . "|1");
                $found = 1;
            } else {
                push(@lines, $_);
            }
        }
        close($fh);
    };
    unless ($found) {
        push(@lines, "$ip_param|" . scalar(localtime()) . "|1");
    }
    eval {
        open(my $fh, '>', $custom_blocklist_file) or die "open";
        print $fh join("\n", @lines) . "\n";
        close($fh);
    };
    sync_with_firewall();
    &redirect_after_action();
} elsif ($action eq 'toggle' && $ip_param ne '') {
    my @lines = ();
    eval {
        open(my $fh, '<', $custom_blocklist_file) or die "open";
        while (<$fh>) {
            chomp;
            my ($current_ip, $date, $status) = split(/\|/, $_);
            if (defined $current_ip && $current_ip eq $ip_param) {
                my $new_status = ($status eq '1') ? '0' : '1';
                push(@lines, "$current_ip|$date|$new_status");
            } else {
                push(@lines, $_);
            }
        }
        close($fh);
    };
    eval {
        open(my $fh, '>', $custom_blocklist_file) or die "open";
        print $fh join("\n", @lines) . "\n";
        close($fh);
    };
    sync_with_firewall();
    &redirect_after_action();
} elsif ($action eq 'remove' && $ip_param ne '') {
    my @lines = ();
    eval {
        open(my $fh, '<', $custom_blocklist_file) or die "open";
        while (<$fh>) {
            chomp;
            my ($current_ip) = split(/\|/, $_);
            push(@lines, $_) unless (defined $current_ip && $current_ip eq $ip_param);
        }
        close($fh);
    };
    eval {
        open(my $fh, '>', $custom_blocklist_file) or die "open";
        print $fh join("\n", @lines) . "\n";
        close($fh);
    };
    sync_with_firewall();
    &redirect_after_action();
}
# --- Redirect after action (to the original page if safe) --------------------
sub redirect_after_action {
    my $target = ($back ne '') ? $back : $ENV{'SCRIPT_NAME'};
    $target = '/cgi-bin/custom_blocklist.cgi' unless (defined $target && $target ne '');
    print "Location: $target\n\n";
    exit;
}
sub action_refused {
    &Header::showhttpheaders();
    &Header::openpage(_('Custom blocklist'), 1, '');
    print "<p><b>@{[ _('Invalid referer') ]}</b></p>";
    &Header::closepage();
    exit;
}
# --- Page display ------------------------------------------------------------
&Header::showhttpheaders();
&Header::openpage(_('Custom blocklist'), 1, '');
&Header::openbigbox('100%', 'left');
&Header::opensection();
# Alert (e.g. attempt to add a local IP).
if ($alert ne '') {
    print "<p style='text-align:center; color:#8B0000; font-weight:bold;'>&#9888; " . esc($alert) . "</p>\n";
}
# Note: blocking mechanism (host group + 4 fixed rules).
print "<p style='font-size:80%;'>Active IPs are blocked across the whole network (incoming and outgoing) via the <b>CustomBlocklist</b> host group (one cb-&lt;ip&gt; host per IP) and four fixed firewall rules, visible in the firewall and host group pages.</p>\n";
load_ipsets();
load_ids_whitelist();
load_ids_blocked();
# Retrieving existing entries
my @entries = ();
if (-e $custom_blocklist_file) {
    eval {
        open(my $fh, '<', $custom_blocklist_file) or die "open";
        while (<$fh>) {
            chomp;
            next if ($_ eq '');
            my ($ip, $date, $status) = split(/\|/, $_);
            next unless (is_valid_ip($ip));
            push(@entries, { ip => $ip, date => $date, status => ($status eq '1') ? 1 : 0 });
        }
        close($fh);
    };
}
# Counters
my $active_count = grep { $_->{status} == 1 } @entries;
my $disabled_count = grep { $_->{status} == 0 } @entries;
print <<END;
<form method="get" action="$ENV{'SCRIPT_NAME'}">
<table style='width:100%;'>
<tr>
<td style='white-space:nowrap;'>
<b>@{[ _('IP address') ]} :</b>
<input type="text" name="ip" size="15" maxlength="15">
</td>
<td style='white-space:nowrap;'>
<input type="hidden" name="action" value="add">
<input type="submit" value="@{[ _('Add') ]}">
</td>
<td style='text-align:right;'>
<b>@{[ _('Active') ]} :</b> $active_count &nbsp;
<b>@{[ _('Disabled') ]} :</b> $disabled_count
</td>
</tr>
</table>
</form>
<br>
<table class="tbl">
<tr>
<th>@{[ _('Country') ]}</th>
<th>@{[ _('IP address') ]}</th>
<th>@{[ _('Date added') ]}</th>
<th>@{[ _('Status') ]}</th>
<th>@{[ _('Blocked by') ]}</th>
<th>IDS</th>
<th>Firewall</th>
<th>Location / DNS</th>
<th>@{[ _('Action') ]}</th>
</tr>
END
if (@entries == 0) {
    print "<tr><td colspan='9'>@{[ _('No custom blocklist entries yet') ]}</td></tr>\n";
}
# Most recent first
foreach my $entry (reverse @entries) {
    my $ip = $entry->{ip};
    my $date = $entry->{date};
    my $status = $entry->{status};
    # Flag and country
    my $cc = eval { &Location::Functions::lookup_country_code($ip); } || '';
    my $flag_icon = &Location::Functions::get_flag_icon($cc) // '';
    my $ccname = eval { &Location::Functions::get_full_country_name($cc); } || '';
    # Nature of blocking: ipset lists containing this IP
    my @sets = ipset_matches($ip);
    my $ipset_html;
    if (@sets) {
        $ipset_html = "<span style='color:#8B0000; font-weight:bold;'>" . join(', ', map { esc($_) } @sets) . "</span>";
    } else {
        $ipset_html = "<span style='color:#1D6B1D;'>" . _('None') . "</span>";
    }
    # IDS status: whitelist or blocking rule
    my $ids_info = ids_info_of($ip);
    my $ids_html;
    if ($ids_info ne '') {
        my $is_wl = ($ids_info =~ /^IDS whitelist/);
        $ids_html = "<span style='color:" . (($is_wl) ? '#1D6B1D' : '#8B0000') . "; font-weight:bold;' title='" . esc($ids_info) . "'>" . esc($ids_info) . "</span>";
    } else {
        $ids_html = "<span style='color:#1D6B1D;'>" . _('None') . "</span>";
    }
    # Matching firewall rule (source OR destination)
    my $fw_line = fw_rule_for_ip($ip);
    my $fw_html;
    if ($fw_line ne '') {
        my $fw_col = ($fw_line =~ /^ACCEPT/) ? '#1D6B1D' : '#8B0000';
        $fw_html = "<span style='color:$fw_col; font-weight:bold;' title='" . esc($fw_line) . "'>" . esc($fw_line) . "</span>";
    } else {
        $fw_html = "<span style='color:#1D6B1D;'>" . _('None') . "</span>";
    }
    # Blocking by location and presence in the DNS Firewall
    my $loc_line = location_info_of($ip);
    my $dns_line = dnsfw_info_of($ip);
    my @loc_parts = ();
    push(@loc_parts, "<span style='color:#8B0000; font-weight:bold;'>" . esc($loc_line) . "</span>") if ($loc_line ne '');
    push(@loc_parts, "<span style='color:#8B0000; font-weight:bold;'>" . esc($dns_line) . "</span>") if ($dns_line ne '');
    my $loc_html = (@loc_parts) ? join("<br>", @loc_parts) : "<span style='color:#1D6B1D;'>" . _('None') . "</span>";
    # Status
    my $status_html = $status
        ? "<span style='color:#8B0000; font-weight:bold;'>" . _('Enabled') . "</span>"
        : "<span style='color:#1D6B1D; font-weight:bold;'>" . _('Disabled') . "</span>";
    # Actions
    my $toggle_label = $status ? _('Allow') : _('Block');
    my $actions = "<a href=\"$ENV{'SCRIPT_NAME'}?action=toggle&ip=$ip\">$toggle_label</a>";
    $actions .= " &nbsp; <a href=\"$ENV{'SCRIPT_NAME'}?action=remove&ip=$ip\" onclick='return confirm(\"" . _('Are you sure?') . "\");'>" . _('Remove') . "</a>";
    print <<END;
<tr>
<td style='text-align:center;'>
<a href='country.cgi#$cc'><img src='$flag_icon' border='0' align='absmiddle' alt='$cc' title='@{[ esc($ccname) ]}' /></a>
</td>
<td>
<a href='/cgi-bin/ipinfo.cgi?ip=$ip'>$ip</a>
</td>
<td>@{[ esc($date) ]}</td>
<td style='text-align:center;'>$status_html</td>
<td style='text-align:center;'>$ipset_html</td>
<td style='text-align:center;'>$ids_html</td>
<td style='text-align:center;'>$fw_html</td>
<td style='text-align:center;'>$loc_html</td>
<td style='text-align:center;'>$actions</td>
</tr>
END
}
print <<END;
</table>
<p style='text-align:center;'>
@{[ _('Every active IP is blocked network-wide, incoming and outgoing, by four firewall rules; every change reloads the firewall.') ]}
</p>
END
&Header::closesection();
&Header::closebigbox();
&Header::closepage();
