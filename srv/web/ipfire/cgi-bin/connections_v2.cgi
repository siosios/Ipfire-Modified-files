connections_v2.cgi
#!/usr/bin/perl
###############################################################################
# #
# IPFire.org - A linux based firewall #
# Copyright (C) 2007-2025 IPFire Team <info@ipfire.org> #
# #
# This program is free software: you can redistribute it and/or modify #
# it under the terms of the GNU General Public License as published by #
# the Free Software Foundation, either version 3 of the License, or #
# (at your option) any later version. #
•
•
•
•
•
# #
# This program is distributed in the hope that it will be useful, #
# but WITHOUT ANY WARRANTY; without even the implied warranty of #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the #
# GNU General Public License for more details. #
# #
# You should have received a copy of the GNU General Public License #
# along with this program. If not, see <http://www.gnu.org/licenses/>. #
# #
###############################################################################
#
# connections_v2.cgi - base : connections.cgi officiel IPFire 2.29
# Projet : ipfire_security_monitor - Version : 3.8.1
#
# Modifications par rapport au script officiel (marquees "AJOUT") :
# 1. Colonne "Statut" : Autorisee / Bloquee AVEC LA RAISON du blocage
# (IP concernee + nom de la liste : blocklist personnalisee ou ipset,
# reseau CIDR precis si applicable), affichee sous le statut et en
# info-bulle.
# 2. Statut IDS (page ids.cgi) : si une extremite de la connexion figure
# sur la liste blanche IDS (/var/ipfire/suricata/ignored, entrees
# actives) ou a ete bloquee par une regle IDS (alertes "blocked"
# de /var/log/suricata/eve.json), l'information est affichee sous
# le statut.
# 3. REGLE PARE-FEU, LOCALISATION ET DNS FIREWALL : premiere regle
# active correspondante de /var/ipfire/firewall/{input,config,outgoing}
# (page firewall.cgi), blocage par localisation (locationblock) et
# presence litterale dans le DNS Firewall (dns/) affiches sous le statut.
# Les regles referencant un groupe d'hotes (cust_grp_src/cust_grp_tgt,
# page firewallhosts.cgi) sont resolues via fwhosts/customgroups.
# 3b. NOM D'HOTE DHCP : pour les IP locales, le nom d'hote attribue par
# le DHCP est affiche en petit sous l'adresse IP source ou destination.
# Resolution amelioree : seuls les baux dynamiques ACTIFS sont retenus
# (un bail expire ou libere retire le nom), les baux fixes
# (dhcp/fixleases) sont prioritaires, et /etc/hosts sert de repli
# pour les appareils qui n'envoient pas de nom au DHCP.
# 4. Colonne "Action" en bout de ligne : pour l'IP distante (zone RED)
# de chaque connexion, lien "Bloquer" (ajout a la blocklist
# personnalisee) ou "Autoriser" (desactivation), gere par
# custom_blocklist.cgi ; retour automatique a la page courante.
# 5. Barre de filtres serveur RESPONSIVE (conteneur flex avec retour
# a la ligne) : statut, protocole, sens, zone, pays, IP, port,
# APPAREIL (liste deroulante des noms d'hote DHCP connus, filtre sur
# la source OU la destination), limite, actualisation, puis
# Appliquer / Remettre a zero centres sur une ligne dediee ; aucun
# element ne sort de l'ecran. Tous memorises.
# 6. Lecture directe de la query string (GET) : Header::getcgihash
# officiel ignore toute requete non-POST ; l'analyse manuelle valide
# chaque parametre et conserve les filtres dans l'URL (le meta
# refresh les preserve donc).
# 7. Actualisation automatique par meta refresh officiel (openpage).
# Tout le reste (legend, couleurs, colonnes, tri, DNAT, drapeaux,
# volumes, etat, TTL) est identique au script officiel.
# Module Switch remplace par des if/elsif (meme logique, plus robuste).
use strict;
# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';
require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/ids-functions.pl";
require "${General::swroot}/location-functions.pl";
my $colour_multicast = "#A0A0A0";
my %settings = ();
&General::readhash("/var/ipfire/ethernet/settings", \%settings);
# --- AJOUT : lecture manuelle de la query string (GET) ----------------------
# Header::getcgihash officiel ne lit QUE les requetes POST ; en method="get"
# les filtres n'etaient donc jamais recus. Analyse et validation ici.
my %cgiparams = ();
if (defined $ENV{'QUERY_STRING'} && $ENV{'QUERY_STRING'} ne '') {
foreach my $pair (split(/&/, $ENV{'QUERY_STRING'})) {
my ($key, $val) = split(/=/, $pair, 2);
next unless (defined $key && $key =~ /^[a-z]+$/);
next unless (defined $val);
$val =~ tr/+/ /;
$val =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
$cgiparams{$key} = $val;
}
}
my $filter = ($cgiparams{'filter'} =~ /^(all|unblocked|blocked)$/) ? $cgiparams{'filter'} : 'all'
my $f_ip = ($cgiparams{'ip'} =~ /^(\d{1,3}(?:\.\d{1,3}){0,2}(?:\.)?)$/) ? $1 : '';
my $f_port = ($cgiparams{'port'} =~ /^(\d{1,5})$/) ? $1 : '';
my $f_country = ($cgiparams{'country'} =~ /^([A-Za-z]{0,2})$/) ? uc($1) : '';
my $f_host = lc(($cgiparams{'host'} =~ /^([A-Za-z0-9._ -]{0,63})$/) ? $1 : '');
my $f_proto = ($cgiparams{'proto'} =~ /^(tcp|udp|icmp)$/) ? uc($1) : '';
my $f_dir = ($cgiparams{'dir'} =~ /^(in|out)$/) ? $1 : '';
my $f_zone = ($cgiparams{'zone'} =~ /^(lan|wifi|dmz|internet|fw|vpn|wireguard|
openvpn|multicast)$/) ? $1 : '';
my $limit = ($cgiparams{'limit'} =~ /^(\d{1,4})$/) ? $1 : '500';
my $refresh = ($cgiparams{'refresh'} =~ /^(\d{1,3})$/) ? $1 : '0';
# Bornes de securite
$limit = 1000 if ($limit > 1000);
$refresh = 0 if ($refresh > 0 && ($refresh < 5 || $refresh > 300));
# --- AJOUT : echappement HTML (anti-XSS) ------------------------------------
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
# --- AJOUT : blocklists en memoire ------------------------------------------
# Cle = IP ou reseau (CIDR ou masque pointe), valeur = nom de la liste
# ('custom' pour la blocklist personnalisee, sinon nom de l'ipset).
my %blocked = ();
sub load_custom_blocklist {
my $file = "${General::swroot}/fwlogs/custom_blocklist.conf";
return unless (-e $file);
eval {
open(my $fh, '<', $file) or die "open";
while (<$fh>) {
chomp;
next if ($_ eq '');
my ($ip, $date, $status) = split(/\|/, $_);
next unless ($ip && $ip =~ /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/);
next if (defined $status && $status ne '1');
$blocked{$ip} = 'custom';
}
close($fh);
};
}
sub load_ipsets {
my @sets = ('custom_blocklist');
if (-e "${General::swroot}/ipblocklist/sources") {
eval {
open(my $fh, '<', "${General::swroot}/ipblocklist/sources") or die "open";
while (<$fh>) {
chomp;
my ($name) = split(/\|/, $_);
push(@sets, $name) if ($name =~ /^[A-Za-z0-9._-]+$/);
}
close($fh);
};
}
foreach my $set (@sets) {
eval {
open(my $ph, "-|", "/usr/sbin/ipset", "list", $set) or die "ipset";
while (<$ph>) {
if (/^(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?)\s*$/) {
$blocked{$1} ||= $set;
}
}
close($ph);
};
}
}
load_custom_blocklist();
load_ipsets();
# --- AJOUT : une IP est-elle bloquee, et par quelle liste ? -----------------
# Appartenance a un reseau CIDR, masque pointe ou prefixe acceptes.
sub ip_in_net($$) {
my ($ip, $net) = @_;
my ($base, $bits) = split('/', $net);
return 0 unless (defined $bits);
if ($bits =~ /^\d+$/) {
# prefixe CIDR, rien a convertir
} elsif ($bits =~ /^\d{1,3}(?:\.\d{1,3}){3}$/) {
my @m = split(/\./, $bits);
my $num = ($m[0]<<24)+($m[1]<<16)+($m[2]<<8)+$m[3];
$bits = 0;
for (my $i = 31; $i >= 0; $i--) {
last unless ($num & (1 << $i));
$bits++;
}
my $full = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
return 0 unless ($num == $full);
} else {
return 0;
}
my @o = split(/\./, $ip);
my @b = split(/\./, $base);
return 0 unless (@o == 4 && @b == 4);
my $num_o = ($o[0]<<24)+($o[1]<<16)+($o[2]<<8)+$o[3];
my $num_b = ($b[0]<<24)+($b[1]<<16)+($b[2]<<8)+$b[3];
my $mask = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
return (($num_o & $mask) == ($num_b & $mask));
}
# Retourne '' si l'IP n'est pas bloquee, sinon une raison lisible :
# "IP x.x.x.x : blocklist personnalisee" ou
# "IP x.x.x.x : ipset <nom> (<reseau>)".
sub blocked_by($) {
my ($ip) = @_;
return '' unless ($ip);
if (exists $blocked{$ip}) {
my $src = $blocked{$ip};
return "$ip : " . (($src eq 'custom')
? "blocklist personnalisée"
: "ipset $src");
}
foreach my $entry (keys %blocked) {
next unless ($entry =~ m{/});
if (ip_in_net($ip, $entry)) {
my $src = $blocked{$entry};
return "$ip : " . (($src eq 'custom')
? "blocklist personnalisée ($entry)"
: "ipset $src ($entry)");
}
}
return '';
}
# --- AJOUT : listes IDS (page ids.cgi / Suricata) ----------------------------
# Liste blanche IDS : /var/ipfire/suricata/ignored (format readhasharray :
# id,adresse,remarque,statut ; adresse = IP ou sous-reseau CIDR).
# Seules les entrees "enabled" sont prises en compte (comme la page ids.cgi).
my %ids_whitelist = (); # adresse -> [remarque, statut]
sub load_ids_whitelist {
my $file = "${General::swroot}/suricata/ignored";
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
# IPs bloquées par l'IDS : alertes d'action "blocked" dans le journal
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
load_ids_whitelist();
load_ids_blocked();
# Information IDS pour une IP : liste blanche active ou regle de blocage.
sub ids_info_of($) {
my ($ip) = @_;
return '' unless ($ip);
# Priorite a la liste blanche (l'IDS ignore alors ces flux).
foreach my $addr (keys %ids_whitelist) {
my ($remark, $status) = @{$ids_whitelist{$addr}};
next unless ($status eq 'enabled');
if ($addr eq $ip || ($addr =~ m{/} && ip_in_net($ip, $addr))) {
return "IDS : liste blanche" . (($remark ne '') ? " ($remark)" : '');
}
}
if (exists $ids_blocked{$ip}) {
my $sig = $ids_blocked{$ip};
return "IDS : bloquée par IDS" . (($sig ne '') ? " ($sig)" : '');
}
return '';
}
&Header::showhttpheaders();
# Collect all known networks
my %networks = (
# Localhost
"127.0.0.0/8" => ${Header::colourfw},
# Multicast
"224.0.0.0/3" => $colour_multicast,
# GREEN
"$settings{'GREEN_ADDRESS'}/32" => ${Header::colourfw},
"$settings{'GREEN_NETADDRESS'}/$settings{'GREEN_NETMASK'}" => ${Header::colourgreen},
# BLUE
"$settings{'BLUE_ADDRESS'}/32" => ${Header::colourfw},
"$settings{'BLUE_NETADDRESS'}/$settings{'BLUE_NETMASK'}" => ${Header::colourblue},
# ORANGE
"$settings{'ORANGE_ADDRESS'}/32" => ${Header::colourfw},
"$settings{'ORANGE_NETADDRESS'}/$settings{'ORANGE_NETMASK'}" => ${Header::colourorange},
);
# RED Address
my $address = &IDS::get_red_address();
if ($address) {
$networks{"${address}/32"} = ${Header::colourfw};
}
# Add all aliases
my @aliases = &Network::get_aliases();
for my $alias (@aliases) {
$networks{"${alias}/32"} = ${Header::colourfw};
}
my %interfaces = (
$settings{'GREEN_DEV'} => ${Header::colourgreen},
$settings{'BLUE_DEV'} => ${Header::colourblue},
$settings{'ORANGE_DEV'} => ${Header::colourorange},
# IPsec
"gre[0-9]+" => ${Header::colourvpn},
"vti[0-9]+" => ${Header::colourvpn},
# OpenVPN
"tun[0-9]+" => ${Header::colourovpn},
);
my @routes = &General::system_output("ip", "route", "show");
# Find all routes
foreach my $intf (keys %interfaces) {
# Skip empty interfaces
next if ($intf eq "");
foreach my $route (grep(/dev ${intf}/, @routes)) {
if ($route =~ m/^(\d+\.\d+\.\d+\.\d+\/\d+)/) {
$networks{$1} = $interfaces{$intf};
}
}
}
# Load the WireGuard client pool
if (-e "/var/ipfire/wireguard/settings") {
my %wgsettings = ();
&General::readhash("/var/ipfire/wireguard/settings", \%wgsettings);
$networks{$wgsettings{'CLIENT_POOL'}} = ${Header::colourwg};
}
# Load routed WireGuard networks
if (-e "/var/ipfire/wireguard/peers") {
my %wgpeers = ();
# Load all peers
&General::readhasharray("/var/ipfire/wireguard/peers", \%wgpeers);
foreach my $key (keys %wgpeers) {
my $networks = $wgpeers{$key}[8];
# Split the string
my @networks = split(/\|/, $networks);
foreach my $network (@networks) {
$networks{$network} = ${Header::colourwg};
}
}
}
# Add OpenVPN net and RED/BLUE/ORANGE entry (when appropriate)
if (-e "${General::swroot}/ovpn/settings") {
my %ovpnsettings = ();
&General::readhash("${General::swroot}/ovpn/settings", \%ovpnsettings);
$networks{$ovpnsettings{'DOVPN_SUBNET'}} = ${Header::colourovpn};
}
# Add OpenVPN net for custom OVPNs
if (-e "${General::swroot}/ovpn/ccd.conf") {
open(OVPNSUB, "${General::swroot}/ovpn/ccd.conf");
foreach my $line (<OVPNSUB>) {
my @ovpn = split(',', $line);
$networks{$ovpn[3]} = ${Header::colourovpn};
}
close(OVPNSUB);
}
open(IPSEC, "${General::swroot}/vpn/config");
my @ipsec = <IPSEC>;
close(IPSEC);
foreach my $line (@ipsec) {
my @vpn = split(',', $line);
my @subnets = split(/\|/, $vpn[12]);
for my $subnet (@subnets) {
$networks{$subnet} = ${Header::colourvpn};
}
}
if (-e "${General::swroot}/ovpn/n2nconf") {
open(OVPNN2N, "${General::swroot}/ovpn/ovpnconfig");
foreach my $line (<OVPNN2N>) {
my @ovpn = split(',', $line);
next if ($ovpn[4] ne 'net');
$networks{$ovpn[12]} = ${Header::colourovpn};
}
close(OVPNN2N);
}
# --- AJOUT : correspondance couleur -> cle de zone (pour le filtre zone) ----
my %colour2zone = (
${Header::colourgreen} => 'lan',
${Header::colourblue} => 'wifi',
${Header::colourorange} => 'dmz',
${Header::colourred} => 'internet',
${Header::colourfw} => 'fw',
${Header::colourvpn} => 'vpn',
${Header::colourwg} => 'wireguard',
${Header::colourovpn} => 'openvpn',
$colour_multicast => 'multicast',
);
# --- AJOUT : zone IPFire d'une adresse ---------------------------------------
sub zone_of($) {
my ($ip) = @_;
my $colour = &ipcolour($ip);
foreach my $c (keys %colour2zone) {
return $colour2zone{$c} if ($c eq $colour);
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
# --- AJOUT : noms d'hote DHCP -------------------------------------------------
# Baux dynamiques (format ISC dhcpd) puis baux fixes (fixleases).
my %dhcp_hostnames = ();
sub load_dhcp_hostnames {
# 1. Baux dynamiques (format ISC dhcpd) : seul un bail dont le dernier
# bloc est ACTIF est retenu ; un bail expire ou libere RETIRE le nom
# (l'ordre du fichier est chronologique, le dernier bloc gagne).
my $file = '/var/state/dhcp/dhcpd.leases';
if (-e $file) {
eval {
open(my $fh, '<', $file) or die "open";
my ($lease_ip, $hostname, $active) = (undef, undef, 0);
while (<$fh>) {
if (/^\s*lease\s+(\d{1,3}(?:\.\d{1,3}){3})\s*\{/) {
$lease_ip = $1;
$hostname = undef;
$active = 0;
} elsif (defined $lease_ip && /^\s*client-hostname\s+"([^"]*)"/) {
$hostname = $1;
} elsif (defined $lease_ip && /^\s*binding state\s+active\s*;/) {
$active = 1;
} elsif (/^\s*\}/) {
if (defined $lease_ip) {
if ($active && defined $hostname && $hostname ne '') {
$dhcp_hostnames{$lease_ip} = $hostname;
} elsif (!$active) {
delete $dhcp_hostnames{$lease_ip};
}
}
$lease_ip = undef;
$hostname = undef;
$active = 0;
}
}
close($fh);
};
}
# 2. Baux fixes : prioritaires (attribution statique par MAC).
# Format officiel (dhcp.cgi) : MAC,IP,ACTIVE(on|vide),NEXT_ADDR,
# FILENAME,ROOTPATH,HOSTNAME,REMARQUE(base64) ; anciens fichiers
# courts : MAC,IP,HOSTNAME,REMARQUE.
$file = "${General::swroot}/dhcp/fixleases";
if (-e $file) {
eval {
open(my $fh, '<', $file) or die "open";
while (<$fh>) {
chomp;
next if ($_ eq '');
my @f = split(/\,/, $_);
next unless (@f >= 3 && $f[1] =~ /^\d{1,3}(?:\.\d{1,3}){3}$/);
my $name = (@f >= 7) ? $f[6] : $f[2];
next if ($name eq '' || $name eq 'on');
next if (@f >= 7 && $f[2] ne 'on'); # bail fixe desactive
$dhcp_hostnames{$f[1]} = $name;
}
close($fh);
};
}
# 3. Repli : /etc/hosts pour les appareils qui n'envoient pas de nom
# au DHCP (IPFire y ecrit les noms des baux fixes).
$file = '/etc/hosts';
if (-e $file) {
eval {
open(my $fh, '<', $file) or die "open";
while (<$fh>) {
chomp;
next if (/^\s*#/ || /^\s*$/);
my @f = split(/\s+/, $_);
next unless (@f >= 2 && $f[0] =~ /^\d{1,3}(?:\.\d{1,3}){3}$/);
next if (exists $dhcp_hostnames{$f[0]});
foreach my $name (@f[1 .. $#f]) {
next if ($name eq 'localhost');
if ($name =~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/) {
$dhcp_hostnames{$f[0]} = $name;
last;
}
}
}
close($fh);
};
}
}
# Nom d'hote DHCP d'une IP, en minuscules pour comparaison, sinon ''.
sub hostname_of_lc {
my ($ip) = @_;
my $h = $dhcp_hostnames{$ip} // '';
return ($h ne '') ? lc($h) : '';
}
load_fw_hosts();
load_fw_rules();
load_locationblock();
load_dnsfw();
load_dhcp_hostnames();
# --- AJOUT : memoisation des recherches de pays -----------------------------
my %cc_cache = ();
sub country_code($) {
my ($ip) = @_;
return '' unless ($ip =~ /^\d{1,3}(?:\.\d{1,3}){3}$/);
return '' if ($ip =~ /^(127\.|224\.|239\.|0\.|255\.)/);
# les reseaux locaux ne sont pas geolocalises
my $colour = &ipcolour($ip);
return '' if ($colour ne ${Header::colourred});
unless (exists $cc_cache{$ip}) {
my $cc = eval { &Location::Functions::lookup_country_code($ip); };
$cc_cache{$ip} = ($@ || !$cc) ? '' : $cc;
}
return $cc_cache{$ip};
}
# --- AJOUT : lecture de la table conntrack, filtres et tri ------------------
# (lecture AVANT le rendu : les filtres sont appliques en amont, la liste
# des pays presents est collectee ici)
my @conntrack_all = ();
my %seen_cc = ();
my %stats = (total => 0, blocked => 0, unblocked => 0);
open(CONNTRACK, "-|", "/usr/local/bin/getconntracktable")
or die "Unable to read conntrack table";
while (my $line = <CONNTRACK>) {
chomp($line);
my @conn = split(' ', $line);
# The first bit is the l3 protocol.
my $l3proto = $conn[0];
# Skip everything that is not IPv4.
if ($l3proto ne 'ipv4') {
next;
}
# L4 protocol (tcp, udp, ...).
my $l4proto = $conn[2];
# Translate unknown protocols.
if ($l4proto eq 'unknown') {
my $l4protonum = $conn[3];
if ($l4protonum eq '2') {
$l4proto = 'IGMP';
} elsif ($l4protonum eq '4') {
$l4proto = 'IPv4 Encap';
} elsif ($l4protonum eq '33') {
$l4proto = 'DCCP';
} elsif ($l4protonum eq '41') {
$l4proto = 'IPv6 Encap';
} elsif ($l4protonum eq '50') {
$l4proto = 'ESP';
} elsif ($l4protonum eq '51') {
$l4proto = 'AH';
} elsif ($l4protonum eq '132') {
$l4proto = 'SCTP';
} else {
$l4proto = $l4protonum;
}
} else {
$l4proto = uc($l4proto);
}
# Source and destination.
my $sip;
my $sip_ret;
my $dip;
my $dip_ret;
my $sport;
my $sport_ret;
my $dport;
my $dport_ret;
my @packets;
my @bytes;
my $ttl = $conn[4];
my $state;
if ($l4proto eq 'TCP') {
$state = $conn[5];
}
# Kick out everything that is not IPv4.
foreach my $item (@conn) {
my ($key, $val) = split('=', $item);
if ($key eq 'src') {
if ($sip == "") {
$sip = $val;
} else {
$dip_ret = $val;
}
} elsif ($key eq 'dst') {
if ($dip == "") {
$dip = $val;
} else {
$sip_ret = $val;
}
} elsif ($key eq 'sport') {
if ($sport == "") {
$sport = $val;
} else {
$dport_ret = $val;
}
} elsif ($key eq 'dport') {
if ($dport == "") {
$dport = $val;
} else {
$sport_ret = $val;
}
} elsif ($key eq 'packets') {
push(@packets, $val);
} elsif ($key eq 'bytes') {
push(@bytes, $val);
}
}
# --- AJOUT : sens entree/sortie et statut de blocage --------------------
# Sens : entree si la destination est locale, sortie si la source est locale.
my $sc = &ipcolour($sip);
my $dc = ($dip ne $dip_ret && $dip_ret) ? &ipcolour($dip_ret) : &ipcolour($dip);
my $is_local_sub = sub {
my ($colour) = @_;
return (($colour ne ${Header::colourred}) && ($colour ne $colour_multicast));
};
my $direction = $is_local_sub->($dc) ? 'in' : ($is_local_sub->($sc) ? 'out' : '');
# --- AJOUT : raison du blocage (premiere IP bloquee trouvee) ------------
my $bl_reason = blocked_by($sip) || blocked_by($dip) || blocked_by($sip_ret) ||
blocked_by($dip_ret);
$stats{total}++;
$bl_reason ? $stats{blocked}++ : $stats{unblocked}++;
# --- AJOUT : filtres serveur -------------------------------------------
next unless ($filter eq 'all' || ($filter eq 'unblocked' && $bl_reason eq '') || ($filter eq 'bl
next if ($f_proto && $l4proto ne $f_proto);
next if ($f_dir && $direction ne $f_dir);
next if ($f_port && $sport != $f_port && $dport != $f_port);
next if ($f_ip && $sip !~ /^\Q$f_ip\E/ && $dip !~ /^\Q$f_ip\E/);
next if ($f_host ne '' && hostname_of_lc($sip) ne $f_host &&
hostname_of_lc($dip) ne $f_host);
# --- AJOUT : filtre par zone (source OU destination) --------------------
if ($f_zone) {
my $dz_ip = ($dip ne $dip_ret && $dip_ret) ? $dip_ret : $dip;
next if (zone_of($sip) ne $f_zone && zone_of($dz_ip) ne $f_zone);
}
# --- AJOUT : pays des deux extremites (memoise) + collecte de la liste --
my $srccc = country_code($sip);
my $dstcc = country_code($dip);
$seen_cc{$srccc} = 1 if ($srccc);
$seen_cc{$dstcc} = 1 if ($dstcc);
next if ($f_country && $srccc ne $f_country && $dstcc ne $f_country);
# La ligne passe tous les filtres : conservee avec sa raison de blocage.
push(@conntrack_all, join(' ', @conn) . " BLREASON=" . $bl_reason);
}
close(CONNTRACK);
# Sort by the remaining lifetime which is in the fifth column
my @conntrack = map { $_->[1] }
sort { $b->[0] <=> $a->[0] }
map { [ (split(' ', $_))[4], $_ ] } @conntrack_all;
# --- AJOUT : actualisation automatique (meta refresh officiel) --------------
my $extrahead = '';
if ($refresh >= 5) {
$extrahead = "<meta http-equiv='refresh' content='$refresh'>";
}
# Show the page.
&Header::openpage(_('Connections'), 1, $extrahead);
&Header::openbigbox('100%', 'left');
&Header::opensection();
# Print legend.
print <<END;
<table style='width:100%'>
<tr>
<td style='text-align:center;'>
<b>@{[ _('Legend') ]} :</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourgreen}; font-weight:bold;'>
<b>@{[ _('LAN') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourred};'>
<b>@{[ _('INTERNET') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourorange};'>
<b>@{[ _('DMZ') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourblue};'>
<b>@{[ _('Wireless') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourfw};'>
<b>IPFire</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourvpn};'>
<b>@{[ _('VPN') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourwg};'>
<b>@{[ _('WireGuard') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$
{Header::colourovpn};'>
<b>@{[ _('OpenVPN') ]}</b>
</td>
<td style='text-align:center; color:#FFFFFF; background-color:$colour_multicast;'>
<b>Multicast</b>
</td>
</tr>
</table>
<br>
END
# --- AJOUT : barre de filtres sur TROIS lignes, memorises -------------------
my $base_url = '/cgi-bin/connections_v2.cgi';
print <<END;
<form method="get" action="$base_url">
<div style='display:flex; flex-wrap:wrap; gap:6px 16px; align-items:center; max-
width:100%;'>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Status') ]} :</b>
<select name="filter">
<option value="all"@{[ $filter eq 'all' ? ' selected' : '' ]}>@{[ _('All
connections') ]}</option>
<option
value="unblocked"@{[ $filter eq 'unblocked' ? ' selected' : '' ]}>@{[ _('Non-
blocked only') ]}</option>
<option
value="blocked"@{[ $filter eq 'blocked' ? ' selected' : '' ]}>@{[ _('Blocked only') ]}</
option>
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Protocol') ]} :</b>
<select name="proto">
<option value=""@{[ $f_proto eq '' ? ' selected' : '' ]}>--</option>
<option value="tcp"@{[ $f_proto eq 'TCP' ? ' selected' : '' ]}>TCP</option>
<option value="udp"@{[ $f_proto eq 'UDP' ? ' selected' : '' ]}>UDP</option>
<option value="icmp"@{[ $f_proto eq 'ICMP' ? ' selected' : '' ]}>ICMP</option>
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Direction') ]} :</b>
<select name="dir">
<option value=""@{[ $f_dir eq '' ? ' selected' : '' ]}>--</option>
<option value="in"@{[ $f_dir eq 'in' ? ' selected' : '' ]}>&#8595;
@{[ _('Incoming') ]}</option>
<option value="out"@{[ $f_dir eq 'out' ? ' selected' : '' ]}>&#8593;
@{[ _('Outgoing') ]}</option>
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Zone') ]} :</b>
<select name="zone">
<option value=""@{[ $f_zone eq '' ? ' selected' : '' ]}>--</option>
<option
value="lan"@{[ $f_zone eq 'lan' ? ' selected' : '' ]}>@{[ _('LAN') ]} (GREEN)</
option>
<option
value="wifi"@{[ $f_zone eq 'wifi' ? ' selected' : '' ]}>@{[ _('Wireless') ]} (BLUE)</
option>
<option
value="dmz"@{[ $f_zone eq 'dmz' ? ' selected' : '' ]}>@{[ _('DMZ') ]} (ORANGE)</
option>
<option
value="internet"@{[ $f_zone eq 'internet' ? ' selected' : '' ]}>@{[ _('INTERNET') ]} (RED)</
option>
<option value="fw"@{[ $f_zone eq 'fw' ? ' selected' : '' ]}>IPFire</option>
<option
value="vpn"@{[ $f_zone eq 'vpn' ? ' selected' : '' ]}>@{[ _('VPN') ]} (IPsec)</
option>
<option
value="wireguard"@{[ $f_zone eq 'wireguard' ? ' selected' : '' ]}>@{[ _('WireGuard') ]}</
option>
<option
value="openvpn"@{[ $f_zone eq 'openvpn' ? ' selected' : '' ]}>@{[ _('OpenVPN') ]}</
option>
<option
value="multicast"@{[ $f_zone eq 'multicast' ? ' selected' : '' ]}>Multicast</
option>
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Country') ]} :</b>
<select name="country">
<option value=""@{[ $f_country eq '' ? ' selected' : '' ]}>--</option>
END
foreach my $cc (sort keys %seen_cc) {
my $cname = eval { &Location::Functions::get_full_country_name($cc); } || '';
$cname =~ s/^\s+|\s+$//g;
print "<option value=\"${cc}\"@{[ $f_country eq $cc ? ' selected' : '' ]}>${cc}
@{[ esc($cname) ]}</option>\n";
}
print <<END;
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('IP address') ]} :</b>
<input type="text" name="ip" size="12" maxlength="15" value="@{[ esc($f_ip) ]}">
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Port') ]} :</b>
<input type="text" name="port" size="6" maxlength="5" value="@{[ esc($f_port) ]}">
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>Appareil :</b>
<select name="host">
<option value=""@{[ $f_host eq '' ? ' selected' : '' ]}>--</option>
END
my %known_hosts = map { lc($dhcp_hostnames{$_}) => $dhcp_hostnames{$_} }
keys %dhcp_hostnames;
foreach my $hn (sort { lc($a) cmp lc($b) } values %known_hosts) {
print "<option value=\"" . lc($hn) . "\"@{[ $f_host eq lc($hn) ? ' selected' :
'' ]}>" . esc($hn) . "</option>\n";
}
print <<END;
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Lines') ]} :</b>
<select name="limit">
END
foreach my $n (100, 200, 500, 1000) {
print "<option value=\"${n}\"@{[ $limit == $n ? ' selected' : '' ]}>${n}</
option>\n";
}
print <<END;
</select>
</div>
<div class="cv2f" style='white-space:nowrap;'>
<b>@{[ _('Refresh') ]} :</b>
<select name="refresh">
<option value="0"@{[ $refresh eq '0' ? ' selected' : '' ]}>--</option>
END
foreach my $n (5, 10, 30, 60) {
print "<option value=\"${n}\"@{[ $refresh == $n ? ' selected' : '' ]}>${n}s</
option>\n";
}
print <<END;
</select>
</div>
<div class="cv2f" style='width:100%; text-align:center; white-space:nowrap;'>
<input type="submit" value="@{[ _('Apply') ]}">
&nbsp;&nbsp;<a href="$base_url">@{[ _('Reset') ]}</a>
</div>
</div>
<p style='text-align:center;'>
<b>@{[ _('Active') ]} :</b> $stats{total} &nbsp;
<b>@{[ _('Non-blocked') ]} :</b> $stats{unblocked} &nbsp;
<b>@{[ _('Blocked') ]} :</b> $stats{blocked}
</p>
</form>
END
# Print table header
print <<END;
<table class="tbl">
<tr>
<th>
@{[ _('Status') ]}
</th>
<th>
@{[ _('Protocol') ]}
</th>
<th colspan='2'>
@{[ _('Source IP: Port') ]}
</th>
<th></th>
<th colspan='2'>
@{[ _('Dest. IP: Port') ]}
</th>
<th></th>
<th colspan='2'>
@{[ _('Data Transfer') ]}
</th>
<th>
@{[ _('Connection') ]}<br>@{[ _('Status') ]}
</th>
<th>
@{[ _('Expires') ]}<br>(@{[ _('H:M:S') ]})
</th>
<th>
@{[ _('Action') ]}
</th>
</tr>
END
my $displayed = 0;
foreach my $line (@conntrack) {
last if ($displayed >= $limit);
# --- AJOUT : la raison de blocage est transportee en fin de ligne ------
my $bl_reason = '';
if ($line =~ s/ BLREASON=(.*)$//) {
$bl_reason = $1;
}
my @conn = split(' ', $line);
# The first bit is the l3 protocol.
my $l3proto = $conn[0];
# Skip everything that is not IPv4.
if ($l3proto ne 'ipv4') {
next;
}
# L4 protocol (tcp, udp, ...).
my $l4proto = $conn[2];
# Translate unknown protocols.
if ($l4proto eq 'unknown') {
my $l4protonum = $conn[3];
if ($l4protonum eq '2') {
$l4proto = 'IGMP';
} elsif ($l4protonum eq '4') {
$l4proto = 'IPv4 Encap';
} elsif ($l4protonum eq '33') {
$l4proto = 'DCCP';
} elsif ($l4protonum eq '41') {
$l4proto = 'IPv6 Encap';
} elsif ($l4protonum eq '50') {
$l4proto = 'ESP';
} elsif ($l4protonum eq '51') {
$l4proto = 'AH';
} elsif ($l4protonum eq '132') {
$l4proto = 'SCTP';
} else {
$l4proto = $l4protonum;
}
} else {
$l4proto = uc($l4proto);
}
# Source and destination.
my $sip;
my $sip_ret;
my $dip;
my $dip_ret;
my $sport;
my $sport_ret;
my $dport;
my $dport_ret;
my @packets;
my @bytes;
my $ttl = $conn[4];
my $state;
if ($l4proto eq 'TCP') {
$state = $conn[5];
}
# Kick out everything that is not IPv4.
foreach my $item (@conn) {
my ($key, $val) = split('=', $item);
if ($key eq 'src') {
if ($sip == "") {
$sip = $val;
} else {
$dip_ret = $val;
}
} elsif ($key eq 'dst') {
if ($dip == "") {
$dip = $val;
} else {
$sip_ret = $val;
}
} elsif ($key eq 'sport') {
if ($sport == "") {
$sport = $val;
} else {
$dport_ret = $val;
}
} elsif ($key eq 'dport') {
if ($dport == "") {
$dport = $val;
} else {
$sport_ret = $val;
}
} elsif ($key eq 'packets') {
push(@packets, $val);
} elsif ($key eq 'bytes') {
push(@bytes, $val);
}
}
my $sip_colour = ipcolour($sip);
# use colour of destination network for DNAT
my $dip_colour = $dip ne $dip_ret ? ipcolour($dip_ret) : ipcolour($dip);
my $sserv = '';
if ($sport < 1024) {
$sserv = uc(getservbyport($sport, lc($l4proto)));
}
my $dserv = '';
if ($dport < 1024) {
$dserv = uc(getservbyport($dport, lc($l4proto)));
}
# Format bytes
my $bytes_in = &General::format_bytes($bytes[0]);
my $bytes_out = &General::format_bytes($bytes[1]);
# enumerate location information
my $srcccode = country_code($sip);
my $src_flag_icon = &Location::Functions::get_flag_icon($srcccode);
my $dstcccode = country_code($dip);
my $dst_flag_icon = &Location::Functions::get_flag_icon($dstcccode);
# Format TTL
$ttl = &General::format_time($ttl);
my $sip_extra;
if ($sip_ret && $sip ne $sip_ret) {
$sip_extra = "<span style='color:#FFFFFF;'>&gt;</span> ";
$sip_extra .= "<a href='/cgi-bin/ipinfo.cgi?ip=$sip_ret'>";
$sip_extra .= "\t<span style='color:#FFFFFF;'>$sip_ret</span>";
$sip_extra .= "</a>";
}
my $dip_extra;
if ($dip_ret && $dip ne $dip_ret) {
$dip_extra = "<span style='color:#FFFFFF;'>&gt;</span> ";
$dip_extra .= "<a href='/cgi-bin/ipinfo.cgi?ip=$dip_ret'>";
$dip_extra .= " <span style='color:#FFFFFF;'>$dip_ret</span>";
$dip_extra .= "</a>";
}
my $sport_extra;
if ($sport ne $sport_ret) {
my $sserv_ret = '';
if ($sport_ret < 1024) {
$sserv_ret = uc(getservbyport($sport_ret, lc($l4proto)));
}
$sport_extra = "<span style='color:#FFFFFF;'>&gt;</span> ";
$sport_extra .= "<a href='https://isc.sans.edu/port.html?port=$sport_ret'
target='top' title='$sserv_ret'>";
$sport_extra .= " <span style='color:#FFFFFF;'>$sport_ret</span>";
$sport_extra .= "</a>";
}
my $dport_extra;
if ($dport ne $dport_ret) {
my $dserv_ret = '';
if ($dport_ret < 1024) {
$dserv_ret = uc(getservbyport($dport_ret, lc($l4proto)));
}
$dport_extra = "<span style='color:#FFFFFF;'>&gt;</span> ";
$dport_extra .= "<a href='https://isc.sans.edu/port.html?port=$dport_ret'
target='top' title='$dserv_ret'>";
$dport_extra .= " <span style='color:#FFFFFF;'>$dport_ret</span>";
$dport_extra .= "</a>";
}
# --- AJOUT : pastille de statut + RAISON du blocage + statut IDS --------
my $status_html;
if ($bl_reason ne '') {
my $safe_reason = esc($bl_reason);
$status_html = "<span style='color:#8B0000; font-weight:bold;'
title='$safe_reason'>@{[ _('Blocked') ]}</span>";
$status_html .= "<br><span style='font-size:80%;'>$safe_reason</span>";
} else {
$status_html = "<span
style='color:#1D6B1D; font-weight:bold;'>@{[ _('Allowed') ]}</span>";
}
# --- AJOUT : action en bout de ligne (IP distante, zone RED) ------------
# Bloquer = ajout (ou re-activation) dans la blocklist personnalisee ;
# Autoriser = desactivation de l'entree personnalisee.
my $action_cell = '';
my $red_colour = ${Header::colourred};
my $action_ip = '';
if (&ipcolour($sip) eq $red_colour) {
$action_ip = $sip;
} elsif (&ipcolour($dip) eq $red_colour) {
$action_ip = $dip;
} elsif ($dip_ret && &ipcolour($dip_ret) eq $red_colour) {
$action_ip = $dip_ret;
} elsif ($sip_ret && &ipcolour($sip_ret) eq $red_colour) {
$action_ip = $sip_ret;
}
if ($action_ip =~ /^\d+\.\d+\.\d+\.\d+$/) {
my $action_back = '/cgi-bin/connections_v2.cgi';
if (exists $blocked{$action_ip} && $blocked{$action_ip} eq 'custom') {
$action_cell = "<a href='/cgi-bin/custom_blocklist.cgi?
action=toggle&amp;ip=$action_ip&amp;back=$action_back'>@{[ _('Allow') ]}</a>";
} else {
$action_cell = "<a href='/cgi-bin/custom_blocklist.cgi?
action=add&amp;ip=$action_ip&amp;back=$action_back'>@{[ _('Block') ]}</a>";
}
}
# --- AJOUT : information IDS (liste blanche ou regle de blocage) --------
# Porte uniquement sur l'IP distante de la ligne.
my $ids_info = ids_info_of($action_ip);
if ($ids_info ne '') {
$status_html .= "<br><span style='font-size:80%;'>&#9888; " . esc($ids_info) . "</
span>";
}
# --- AJOUT : regle pare-feu, localisation et DNS Firewall --------------
my $fw_line = fw_rule_info($sip, $dip, $l4proto);
if ($fw_line ne '') {
$status_html .= "<br><span style='font-size:80%;'>&#9878; PF : " .
esc($fw_line) . "</span>";
}
my $loc_line = location_info_of($action_ip);
if ($loc_line ne '') {
$status_html .= "<br><span style='font-size:80%;'>&#9888; " . esc($loc_line) . "</
span>";
}
my $dnsfw_line = dnsfw_info_of($action_ip);
if ($dnsfw_line ne '') {
$status_html .= "<br><span style='font-size:80%;'>&#9888; " .
esc($dnsfw_line) . "</span>";
}
# --- AJOUT : nom d'hote DHCP sous l'adresse IP --------------------------
my $sip_host = $dhcp_hostnames{$sip} // '';
my $dip_host = $dhcp_hostnames{$dip} // '';
my $sip_host_html = ($sip_host ne '') ? "<br><span style='font-size:80%;
color:#FFFFFF;'>&#128421; " . esc($sip_host) . "</span>" : '';
my $dip_host_html = ($dip_host ne '') ? "<br><span style='font-size:80%;
color:#FFFFFF;'>&#128421; " . esc($dip_host) . "</span>" : '';
print <<END;
<tr>
<td style='text-align:center;'>$status_html</td>
<td style='text-align:center;'>$l4proto</td>
<td style='text-align:center; background-color:$sip_colour;'>
<a href='/cgi-bin/ipinfo.cgi?ip=$sip'>
<span style='color:#FFFFFF;'>$sip</span>
</a>
$sip_extra
$sip_host_html
</td>
<td style='text-align:center; background-color:$sip_colour;'>
<a href='https://isc.sans.edu/port.html?port=$sport' target='top' title='$sserv'>
<span style='color:#FFFFFF;'>$sport</span>
</a>
$sport_extra
</td>
<td style='text-align:center; background-color:$sip_colour;'>
<a href='country.cgi#$srcccode'><img src='$src_flag_icon' border='0'
align='absmiddle' alt='$srcccode' title='$srcccode' /></a>
</td>
<td style='text-align:center; background-color:$dip_colour;'>
<a href='/cgi-bin/ipinfo.cgi?ip=$dip'>
<span style='color:#FFFFFF;'>$dip</span>
</a>
$dip_extra
$dip_host_html
</td>
<td style='text-align:center; background-color:$dip_colour;'>
<a href='https://isc.sans.edu/port.html?port=$dport' target='top' title='$dserv'>
<span style='color:#FFFFFF;'>$dport</span>
</a>
$dport_extra
</td>
<td style='text-align:center; background-color:$dip_colour;'>
<a href='country.cgi#$dstcccode'><img src='$dst_flag_icon' border='0'
align='absmiddle' alt='$dstcccode' title='$dstcccode' /></a>
</td>
<td class="text-right">
&gt; $bytes_in
</td>
<td class="text-right">
&lt; $bytes_out
</td>
<td style='text-align:center;'>$state</td>
<td style='text-align:center;'>$ttl</td>
<td style='text-align:center;'>$action_cell</td>
</tr>
END
$displayed++;
}
if ($displayed == 0) {
print "<tr><td colspan='13'>@{[ _('No connections match the current filters') ]}</
td></tr>\n";
}
# Close the main table.
print "</table>";
&Header::closesection();
&Header::closebigbox();
&Header::closepage();
sub ipcolour($) {
my $address = shift;
# Sort all networks so we find the best match
my @networks = reverse sort {
&Network::get_prefix($a) <=> &Network::get_prefix($b)
} keys %networks;
foreach my $network (@networks) {
if (defined $network) {
if (&Network::check_subnet($network)) {
if (&Network::ip_address_in_network($address, $network)) {
return $networks{$network};
}
}
}
}
# If we don't know the network, the address must be from the RED network
return ${Header::colourred};
}
1;
