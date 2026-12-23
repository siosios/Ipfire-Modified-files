#!/usr/bin/perl
###############################################################################
# #
# ipfire_security_monitor - custom_blocklist.cgi - Version : 2.4.0 #
# #
# Gestion de la blocklist personnalisee IPFire (/var/ipfire/fwlogs/ #
# custom_blocklist.conf) avec : #
# - structure et theme IPFire officiels (header.pl) ; #
# - drapeau et pays de chaque IP (Location::Functions) ; #
# - NATURE DU BLOCAGE : listes ipset ipblocklist contenant l'IP #
# (correspondance exacte ou par sous-reseau CIDR) ; #
# - STATUT IDS (page ids.cgi) : liste blanche IDS active #
# (/var/ipfire/suricata/ignored) ou regle IDS ayant bloque l'IP #
# (alertes "blocked" de /var/log/suricata/eve.json) ; #
# - REGLE PARE-FEU : premiere regle active de
# /var/ipfire/firewall/{input,config,outgoing} correspondant a l'IP ;
# BLOCAGE PAR LOCALISATION (firewall/locationblock) et presence
# litterale dans le DNS Firewall (dns/) signales dans le tableau ;
# - actions : ajouter, activer/desactiver (toggle), retirer ; #
# - lecture des parametres GET (Header::getcgihash officiel ignore #
# les requetes non-POST, comme constate dans connections_v2.cgi) ; #
# - verification du referer (anti-CSRF, meme logique que getcgihash) ; #
# - validation stricte de l'IP et de l'action ; #
# - BLOCAGE REEL DANS TOUT LE RESEAU : un hote personnalise #
# "cb-<ip>" (/32) par IP active dans fwhosts/customhosts, tous #
# membres du groupe d'hotes "CustomBlocklist" (customgroups), #
# reference par QUATRE regles DROP fixes seulement (une par sens) #
# dans firewall/{input,config,outgoing} avec la remarque #
# "CustomBlocklist" ; les anciennes regles par IP sont purgees #
# automatiquement, puis le pare-feu est recharge : entree vers #
# IPFire, sortie d'IPFire, transit vers l'IP et transit depuis l'IP ; #
# - protection : une IP locale (LAN, Wi-Fi, DMZ, pare-feu ou plage #
# privee RFC1918) ne peut pas etre ajoutee, une alerte est affichee ; #
# - verification du referer tolerante au port (l'interface web IPFire #
# ecoute souvent sur un port non standard, ex. 444 ; sinon toute #
# action etait refusee). #
# #
# Lien depuis connections_v2.cgi : ?action=add|toggle&ip=x.x.x.x #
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
# --- Lecture des parametres (GET ou POST) avec decodage URL -----------------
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
# --- Echappement HTML (anti-XSS) ---------------------------------------------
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
return 0 unless ($ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
return (($1 <= 255) && ($2 <= 255) && ($3 <= 255) && ($4 <= 255));
}
# --- IP locale ? (LAN, Wi-Fi, DMZ, pare-feu, plages privees) ------------------
# Une IP locale ne doit jamais pouvoir etre bloquee : cela couperait
# l'acces au reseau ou au pare-feu lui-meme.
sub is_local_ip {
my ($ip) = @_;
return 1 unless (is_valid_ip($ip));
# Boucle locale, non-specifiee, link-local, plages privees (RFC1918),
# multicast et broadcast.
return 1 if ($ip =~ /^(127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|
3[01])\.|22[4-9]\.|23[0-9]\.|255\.)/);
# Zones reelles GREEN/BLUE/ORANGE et adresses du pare-feu.
return (zone_of($ip) ne 'internet');
}
# --- Verification du referer (anti-CSRF, logique officielle getcgihash) -----
sub referer_ok {
my $referer = $ENV{'HTTP_REFERER'} || '';
my $server = $ENV{'SERVER_NAME'} || $ENV{'HTTP_HOST'} || '';
return 1 if ($referer eq '' || $server eq '');
$referer =~ m{^https?\://([^/]+)};
my $ref_host = $1 // '';
# Le port est ignore des deux cotes : l'interface d'IPFire ecoute
# souvent sur un port non standard (ex. 444) et HTTP_REFERER
# contient alors host:port alors que SERVER_NAME n'a pas de port.
$ref_host =~ s/:\d+$//;
(my $srv_host = $server) =~ s/:\d+$//;
return (lc($ref_host) eq lc($srv_host));
}
# --- Appartenance a un reseau CIDR --------------------------------------------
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
# --- Listes ipset ipblocklist en memoire --------------------------------------
# Cle = IP ou reseau CIDR, valeur = nom de l'ipset.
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
open(my $ph, "-|", "/usr/sbin/ipset", "list", $set) or die "ipset";
while (<$ph>) {
if (/^(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?)\s*$/) {
$ipset_entries{$1} = $set;
}
}
close($ph);
};
}
}
# Listes ipset contenant une IP (exacte ou par sous-reseau).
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
# --- Listes IDS (page ids.cgi / Suricata) -------------------------------------
# Liste blanche IDS : /var/ipfire/suricata/ignored (format readhasharray :
# id,adresse,remarque,statut ; adresse = IP ou sous-reseau CIDR).
# Seules les entrees "enabled" sont prises en compte (comme la page ids.cgi).
my %ids_whitelist = (); # adresse -> [remarque, statut]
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
# IPs bloquees par l'IDS : alertes d'action "blocked" dans le journal
# Suricata eve.json ; ip -> nom de la regle (signature).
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
# Information IDS pour une IP : liste blanche active ou regle de blocage.
sub ids_info_of($) {
my ($ip) = @_;
return '' unless ($ip);
foreach my $addr (keys %ids_whitelist) {
my ($remark, $status) = @{$ids_whitelist{$addr}};
next unless ($status eq 'enabled');
if ($addr eq $ip || ($addr =~ m{/} && ip_in_net($ip, $addr))) {
return "Liste blanche IDS" . (($remark ne '') ? " ($remark)" : '');
}
}
if (exists $ids_blocked{$ip}) {
my $sig = $ids_blocked{$ip};
return "Bloquée par IDS" . (($sig ne '') ? " ($sig)" : '');
}
return '';
}
# --- AJOUT : zone IPFire d'une adresse (GREEN/BLUE/ORANGE via settings) ------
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
# --- AJOUT : pare-feu (regles firewall.cgi), localisation et DNS Firewall ----
# Regles pare-feu : /var/ipfire/firewall/{input,config,outgoing}
# Format B (avec chaine) : id,ACTION,CHAINE,ACTIVE,src_type,src,tgt_type,tgt,...
# Format A (sans chaine) : id,ACTION,ACTIVE,src_type,src,tgt_type,tgt,...
# Resolution des noms : fwhosts/customnetworks (name,reseau,masque) et
# fwhosts/customhosts (name,type,adresse).
my %fw_custom_networks = (); # nom -> reseau/masque (CIDR ou masque pointe)
my %fw_custom_hosts = (); # nom -> IP ou IP/masque
my %fw_groups = (); # nom de groupe -> [ [membre, type], ... ]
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
# Groupes d'hotes (customgroups : id?,grpname,remark,member,type).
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
# Regles chargees : [action, active, chaine, src_type, src, tgt_type, tgt, prot,
remarque]
my @fw_rules = ();
sub load_fw_rules {
my @files = ("${General::swroot}/firewall/input", "${General::swroot}/firewall/
config", "${General::swroot}/firewall/outgoing");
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
# Format B : chaine en position 2
$active = $f[3]; $chain = $f[2];
$si = 4; $pi = 9; $ri = 17;
} else {
# Format A : active en position 2
$active = $f[2]; $chain = '';
$si = 3; $pi = 8; $ri = 16;
}
# Remarque : dernier champ textuel de la ligne (scan arriere),
# les champs numeriques et les indicateurs ON/OFF sont ignores.
my $remark = '';
for (my $i = $#f; $i > 10; $i--) {
if (defined $f[$i] && $f[$i] ne '' && $f[$i] =~ /[A-Za-z]{3}/ && $f[$i] !~ /^(ON|
OFF|ACCEPT|DROP|REJECT|TCP|UDP|ICMP|IGMP|ALL|AUTO|dnat|snat|second|minute|hour|day|
RED|GREEN|BLUE|ORANGE|IPFire|VPN)$/) {
$remark = $f[$i];
last;
}
}
push(@fw_rules, [$action, $active, $chain, $f[$si], $f[$si+1], $f[$si+2], $f[$si+3], $f[$pi] // '
}
close($fh);
};
}
}
# Convertit un masque pointe (255.255.255.0) en longueur de prefixe.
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
# Le reseau (IP seule, IP/CIDR ou IP/masque pointe) contient-il l'IP ?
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
# Un cote de regle correspond-il a l'IP ? (ALL, IP/CIDR direct, zone,
# reseau, hote ou groupe personnalise)
sub fw_side_matches {
my ($type, $val, $ip) = @_;
return 1 if (defined $val && $val eq 'ALL');
return 0 unless ($ip && defined $val && $val ne '');
# IP ou sous-reseau direct (CIDR ou masque pointe)
return fw_net_matches($val, $ip)
if ($val =~ /^\d{1,3}(?:\.\d{1,3}){3}(?:\/(?:\d{1,2}|\d{1,3}(?:\.\d{1,3}){3}))?$/);
# Zones standards
if ($type =~ /std_net/ || $type =~ /std_host/) {
my %zmap = ('GREEN' => 'lan', 'BLUE' => 'wifi', 'ORANGE' => 'dmz', 'RED' => 'internet', 'IPFire'
return 1 if ($val eq 'ALL');
return (zone_of($ip) eq $zmap{$val}) if (exists $zmap{$val});
if ($val =~ /IPsec|VPN/i) { return (zone_of($ip) eq 'vpn'); }
if ($val =~ /OpenVPN/i) { return (zone_of($ip) eq 'openvpn'); }
if ($val =~ /WireGuard/i) { return (zone_of($ip) eq 'wireguard'); }
return 0;
}
# Reseaux et hotes personnalises
if ($type =~ /cust_net/ && exists $fw_custom_networks{$val}) {
return fw_net_matches($fw_custom_networks{$val}, $ip);
}
if ($type =~ /cust_host/ && exists $fw_custom_hosts{$val}) {
return fw_net_matches($fw_custom_hosts{$val}, $ip);
}
# Groupes d'hotes personnalises (fwhosts/customgroups)
if ($type =~ /cust_grp/ && exists $fw_groups{$val}) {
foreach my $m (@{$fw_groups{$val}}) {
my ($mname, $mtype) = @{$m};
next unless (defined $mname && $mname ne '');
if ($mtype eq 'Custom Host' && exists $fw_custom_hosts{$mname}) {
return 1 if (fw_net_matches($fw_custom_hosts{$mname}, $ip));
} elsif ($mtype eq 'Custom Network' && exists $fw_custom_networks{$mname}) {
return 1 if (fw_net_matches($fw_custom_networks{$mname}, $ip));
} elsif ($mtype eq 'Standard Network') {
my %zmap = ('GREEN' => 'lan', 'BLUE' => 'wifi', 'ORANGE' => 'dmz', 'RED' => 'internet', 'IPFire'
return 1 if ($mname eq 'ALL' || (exists $zmap{$mname} &&
zone_of($ip) eq $zmap{$mname}));
}
}
return 0;
}
return 0;
}
# Premiere regle active correspondant a un couple source/destination
# (heavistique : ordre des fichiers input, config, outgoing).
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
$txt .= " ($r->[8])" if ($r->[8] ne '');
$txt .= " [$r->[2]]" if ($r->[2] ne '');
return $txt;
}
return '';
}
# Premiere regle active dont la source OU la destination correspond a l'IP.
sub fw_rule_for_ip {
my ($ip) = @_;
return '' unless (@fw_rules && $ip);
foreach my $r (@fw_rules) {
next unless ($r->[1] eq 'ON');
if (fw_side_matches($r->[3], $r->[4], $ip) ||
fw_side_matches($r->[5], $r->[6], $ip)) {
my $txt = $r->[0];
$txt .= " ($r->[8])" if ($r->[8] ne '');
$txt .= " [$r->[2]]" if ($r->[2] ne '');
return $txt;
}
}
return '';
}
# --- AJOUT : blocage par localisation (location-block.cgi) -------------------
# /var/ipfire/firewall/locationblock : LOCATIONBLOCK_ENABLED=on et <PAYS>=on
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
return "Localisation : pays bloqué ($cc)";
}
# --- AJOUT : DNS Firewall (dnsbl.cgi) ----------------------------------------
# Le DNS Firewall bloque des domaines ; on verifie la presence litterale
# de l'IP dans les fichiers du DNS Firewall.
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
foreach my $f ("${General::swroot}/dns/dnsbl.json", "${General::swroot}/dns/
custom_domains") {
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
# --- Creation du fichier si absent -------------------------------------------
unless (-e $custom_blocklist_file) {
open(my $fh, '>', $custom_blocklist_file);
close($fh);
}
# --- BLOCAGE REEL : groupe d'hotes CustomBlocklist + 4 regles fixes -----------
# Les IP actives sont regroupees dans un groupe d'hotes "CustomBlocklist"
# (visible dans la page des groupes de pare-feu) : un hote "cb-<ip>" (/32)
# par IP active dans customhosts, un membre par IP dans customgroups.
# QUATRE regles DROP fixes seulement (une par sens) referencent ce groupe
# (cust_grp_src / cust_grp_tgt) avec la remarque "CustomBlocklist" :
# 1. INPUTFW : source = groupe -> IPFire (entree) ;
# 2. OUTGOINGFW : IPFire -> destination = groupe (sortie) ;
# 3. FORWARDFW : source = groupe -> toutes destinations (transit) ;
# 4. FORWARDFW : toutes sources -> destination = groupe (transit).
# Les anciennes regles par IP (remarque "CustomBlocklist <ip>") sont purgees
# automatiquement a chaque synchronisation, puis le pare-feu est recharge.
# Le fichier local-blocked-hosts reste ecrit pour compatibilite.
my $fw_tag = 'CustomBlocklist';
my $fw_grp = 'CustomBlocklist';
my $fw_grpm = 'Custom blocklist';
sub fw_rule_line {
# Ligne au format officiel (writehasharray : id + 38 champs, 0-37).
my ($id, $chain, $src_type, $src, $tgt_type, $tgt, $remark) = @_;
my @f = ('') x 38;
$f[0] = 'DROP'; # action
$f[1] = $chain; # chaine
$f[2] = 'ON'; # regle active
$f[3] = $src_type; # type source
$f[4] = $src; # source
$f[5] = $tgt_type; # type destination
$f[6] = $tgt; # destination
$f[16] = $remark; # remarque
$f[26] = '00:00'; # heure de debut
$f[27] = '00:00'; # heure de fin
$f[29] = 'AUTO'; # NAT (valeur par defaut, desactive)
$f[31] = 'dnat';
$f[36] = 'second';
return join(',', $id, @f);
}
# Nom d'hote personnalise representant une IP (cb-1-2-3-4).
sub fw_host_name_of_ip {
my ($ip) = @_;
my $n = $ip;
$n =~ s/\./-/g;
return "cb-$n";
}
# Ecriture atomique d'une liste de lignes dans un fichier (LF, sans CR).
sub rewrite_file_list {
my ($file, @lines) = @_;
eval {
open(my $fh, '>', $file) or die "open";
print $fh join("\n", @lines) . "\n" if (@lines);
close($fh);
};
}
sub sync_with_firewall {
# 1. IP actives de la blocklist personnalisee.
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
# 2. Fichier local-blocked-hosts conserve (compatibilite).
eval {
open(my $fh_write, '>', $local_blocked_hosts) or die "open";
print $fh_write "# Custom Blocklist - Generated by IPFire\n";
print $fh_write "# Do not edit manually\n";
print $fh_write join("\n", @active_ips) . "\n" if (@active_ips);
close($fh_write);
};
# 3. hotes personnalises : purge des hotes geres puis un cb-<ip> (/32)
# par IP active (format customhosts : id,name,ip,<IP>/255.255.255.255,remark).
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
next if ($f[-1] eq $fw_tag); # hotes geres par ce script
next if (@f >= 2 && $f[1] =~ /^cb-\d{1,3}(-\d{1,3}){3}$/);
push(@ch_lines, $_);
my ($id) = split(/,/, $_, 2);
$ch_maxid = $id if (defined $id && $id =~ /^\d+$/ && $id > $ch_maxid);
}
close($fh);
};
}
foreach my $ip (@active_ips) {
$ch_maxid++;
push(@ch_lines, join(',', $ch_maxid, fw_host_name_of_ip($ip), 'ip', "$ip/
255.255.255.255", $fw_tag));
}
rewrite_file_list($ch_file, @ch_lines);
# 4. groupe d'hotes CustomBlocklist : purge puis un membre par IP active
# (format customgroups : id,grpname,remark,member,type).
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
next if (@f >= 2 && $f[1] eq $fw_grp); # membres geres par ce script
push(@cg_lines, $_);
my ($id) = split(/,/, $_, 2);
$cg_maxid = $id if (defined $id && $id =~ /^\d+$/ && $id > $cg_maxid);
}
close($fh);
};
}
foreach my $ip (@active_ips) {
$cg_maxid++;
push(@cg_lines, join(',', $cg_maxid, $fw_grp, $fw_grpm,
fw_host_name_of_ip($ip), 'Custom Host'));
}
rewrite_file_list($cg_file, @cg_lines);
# 5. regles pare-feu : purge de TOUTES les lignes marquees (anciennes
# regles par IP "CustomBlocklist <ip>" et regles groupe) puis
# reecriture des QUATRE regles fixes.
my %fw_files = (
'INPUTFW' => "$swroot/firewall/input",
'FORWARDFW' => "$swroot/firewall/config",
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
next if (/(^|,)\Q$fw_tag\E(,| |$)/); # regles gerees par ce script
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
push(@lines,
fw_rule_line($maxid, $chain, $r->[0], $r->[1], $r->[2], $r->[3], $fw_tag));
}
}
rewrite_file_list($file, @lines);
}
# 6. Rechargement du pare-feu.
system("/etc/init.d/firewall restart >/dev/null 2>&1");
}
# --- Actions ------------------------------------------------------------------
my %params = read_cgi_params();
my $action = ($params{'action'} =~ /^(add|toggle|remove)$/) ? $params{'action'} : '';
my $ip_param = (is_valid_ip($params{'ip'})) ? $params{'ip'} : '';
my $back = ($params{'back'} =~ m{^/[A-Za-z0-9._/?=&%:.-]+$}) ? $params{'back'} : '';
# Une IP locale ne peut pas etre bloquee : alerte, aucune sauvegarde.
my $alert = '';
if ($action eq 'add' && $ip_param ne '' && is_local_ip($ip_param)) {
$alert = "L'adresse IP $ip_param est locale (LAN, Wi-Fi, DMZ ou pare-feu) : elle
ne peut pas etre ajoutee a la blocklist.";
$action = '';
$ip_param = '';
}
# Referer local obligatoire pour toute action (anti-CSRF).
if ($action ne '' && !referer_ok()) {
&action_refused();
}
if ($action eq 'add' && $ip_param ne '') {
# Ajout ; si l'IP existe deja, elle est re-activee avec une nouvelle date.
my $found = 0;
my @lines = ();
eval {
open(my $fh, '<', $custom_blocklist_file) or die "open";
while (<$fh>) {
chomp;
my ($current_ip) = split(/\|/, $_);
if ($current_ip eq $ip_param) {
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
if ($current_ip eq $ip_param) {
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
push(@lines, $_) unless ($current_ip eq $ip_param);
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
# --- Redirection apres action (vers la page d'origine si sure) ---------------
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
# --- Affichage de la page ------------------------------------------------------
&Header::showhttpheaders();
&Header::openpage(_('Custom blocklist'), 1, '');
&Header::openbigbox('100%', 'left');
&Header::opensection();
# Alerte (ex. tentative d'ajout d'une IP locale).
if ($alert ne '') {
print "<p style='text-align:center; color:#8B0000; font-weight:bold;'>&#9888; " .
esc($alert) . "</p>\n";
}
# Note : mecanisme de blocage (groupe d'hotes + 4 regles fixes).
print "<p style='font-size:80%;'>Les IP actives sont bloquées dans tout le réseau
(entrée et sortie) via le groupe d'hôtes <b>CustomBlocklist</b> (un hôte cb-
&lt;ip&gt; par IP) et quatre règles pare-feu fixes, visibles dans les pages pare-
feu et groupes d'hôtes.</p>\n";
load_ipsets();
load_ids_whitelist();
load_ids_blocked();
# Recuperation des entrees existantes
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
# Compteurs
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
<th>Pare-feu</th>
<th>Localisation / DNS</th>
<th>@{[ _('Action') ]}</th>
</tr>
END
if (@entries == 0) {
print "<tr><td colspan='9'>@{[ _('No custom blocklist entries yet') ]}</td></tr>\n";
}
# Les plus recentes en premier
foreach my $entry (reverse @entries) {
my $ip = $entry->{ip};
my $date = $entry->{date};
my $status = $entry->{status};
# Drapeau et pays
my $cc = eval { &Location::Functions::lookup_country_code($ip); } || '';
my $flag_icon = &Location::Functions::get_flag_icon($cc);
my $ccname = eval { &Location::Functions::get_full_country_name($cc); } || '';
# Nature du blocage : listes ipset contenant cette IP
my @sets = ipset_matches($ip);
my $ipset_html;
if (@sets) {
$ipset_html = "<span style='color:#8B0000; font-weight:bold;'>@{[ join(', ', map
{ esc($_) } @sets) ]}</span>";
} else {
$ipset_html = "<span style='color:#1D6B1D;'>@{[ _('None') ]}</span>";
}
# Statut IDS : liste blanche ou regle de blocage
my $ids_html;
my $ids_info = ids_info_of($ip);
if ($ids_info ne '') {
my $is_wl = ($ids_info =~ /^Liste blanche/);
$ids_html = "<span style='color:" . (($is_wl) ? '#1D6B1D' : '#8B0000') . "; font-
weight:bold;' title='@{[ esc($ids_info) ]}'>@{[ esc($ids_info) ]}</span>";
} else {
$ids_html = "<span style='color:#1D6B1D;'>@{[ _('None') ]}</span>";
}
# Regle pare-feu correspondante (source OU destination)
my $fw_line = fw_rule_for_ip($ip);
my $fw_html;
if ($fw_line ne '') {
my $fw_col = ($fw_line =~ /^ACCEPT/) ? '#1D6B1D' : '#8B0000';
$fw_html = "<span style='color:$fw_col; font-weight:bold;'
title='@{[ esc($fw_line) ]}'>@{[ esc($fw_line) ]}</span>";
} else {
$fw_html = "<span style='color:#1D6B1D;'>@{[ _('None') ]}</span>";
}
# Blocage par localisation et presence dans le DNS Firewall
my $loc_line = location_info_of($ip);
my $dns_line = dnsfw_info_of($ip);
my @loc_parts = ();
push(@loc_parts, "<span style='color:#8B0000; font-
weight:bold;'>@{[ esc($loc_line) ]}</span>") if ($loc_line ne '');
push(@loc_parts, "<span style='color:#8B0000; font-
weight:bold;'>@{[ esc($dns_line) ]}</span>") if ($dns_line ne '');
my $loc_html = (@loc_parts) ? join("<br>", @loc_parts) : "<span
style='color:#1D6B1D;'>@{[ _('None') ]}</span>";
# Statut
my $status_html = $status
? "<span style='color:#8B0000; font-weight:bold;'>@{[ _('Enabled') ]}</span>"
: "<span style='color:#1D6B1D; font-weight:bold;'>@{[ _('Disabled') ]}</span>";
# Actions
my $toggle_label = $status ? _('Allow') : _('Block');
my $actions = "<a href=\"$ENV{'SCRIPT_NAME'}?
action=toggle&ip=$ip\">$toggle_label</a>";
$actions .= " &nbsp; <a href=\"$ENV{'SCRIPT_NAME'}?action=remove&ip=$ip\"";
$actions .= " onclick='return confirm(\"" . _('Are you sure?') . "\");'>";
$actions .= _('Remove') . "</a>";
print <<END;
<tr>
<td style='text-align:center;'>
<a href='country.cgi#$cc'><img src='$flag_icon' border='0' align='absmiddle'
alt='$cc' title='@{[ esc($ccname) ]}' /></a>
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
@{[ _('Every active IP is blocked network-wide, incoming and outgoing, by four
firewall rules; every change reloads the firewall.') ]}
</p>
END
&Header::closesection();
&Header::closebigbox();
&Header::closepage();