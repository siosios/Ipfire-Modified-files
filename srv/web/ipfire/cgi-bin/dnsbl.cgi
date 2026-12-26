#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2026  IPFire Team  <info@ipfire.org>                     #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################

use strict;
use Digest::SHA qw(sha256_hex);
use JSON::PP;
use Net::LibIDN2 ':all';

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/network-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %mainsettings = ();
my %settings = ();
my %cgiparams = ();
my %custom_domains = ();
my $dnsbl;

# Arrays which contain the custom defined domain names.
my @custom_allowed_domains = ();
my @custom_blocked_domains = ();

# File which contains the available filtering categories.
my $dnsbl_json_file = "${General::swroot}/dns/dnsbl.json";

# File wich contains the configured filtering rules.
my $settings_file = "${General::swroot}/dns/dnsbl";

# File which contains the elements of the custom allow and block lists.
my $custom_domains_file = "${General::swroot}/dns/custom_domains";

# File which contains user supplied RPZ feeds. Keeping this separate from
# dnsbl.json prevents Core Updates from overwriting locally configured feeds.
my $custom_dnsbl_json_file = "${General::swroot}/dns/custom_dnsbl.json";

# Directory which contains the downloaded RPZ zone files.
my $rpz_directory = "/var/lib/knot-resolver/zones";

# Read-in main settings, for language and theme.
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

# Get the available network zones, based on the config type of the system and store
# the list of zones in an array.
my @network_zones = &Network::get_available_network_zones();

# Get the available filter categories.
#
# Read-in the dnsbl.json file content.
my $json_file = &General::read_file($dnsbl_json_file);

# Call the JSON parser to parse the dnsbl.json file content.
if ($json_file) {
	$dnsbl = decode_json($json_file);
}

$dnsbl = [] unless (ref($dnsbl) eq "ARRAY");

# Append custom lists to the built-in catalogue at runtime.
my $custom_dnsbl = [];

if (-f $custom_dnsbl_json_file) {
	my $custom_json = &General::read_file($custom_dnsbl_json_file);

	if ($custom_json) {
		eval { $custom_dnsbl = decode_json($custom_json); };
		$custom_dnsbl = [] if ($@ || ref($custom_dnsbl) ne "ARRAY");
	}

	# Only keep entries which look like lists. A malformed entry must not
	# break the whole page.
	@{ $custom_dnsbl } = grep {
		(ref($_) eq "HASH") && $_->{'zone'} && $_->{'name'}
	} @{ $custom_dnsbl };
}

push(@{ $dnsbl }, @{ $custom_dnsbl });

my @errormessages = ();
my @infomessages = ();

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%cgiparams);

# Add a custom RPZ feed.
if ($cgiparams{'ACTION'} eq _('Add Custom List')) {
	my $name = $cgiparams{'CUSTOM_LIST_NAME'} || "";
	my $url = $cgiparams{'CUSTOM_LIST_URL'} || "";
	my $description = $cgiparams{'CUSTOM_LIST_DESCRIPTION'} || "";
	my $license = $cgiparams{'CUSTOM_LIST_LICENSE'} || "";

	for ($name, $url, $description, $license) {
		s/^\s+|\s+$//g;
	}

	unless ($name) {
		push(@errormessages, _('A name for the custom list is required.'));
		&UI::Validate::mark("CUSTOM_LIST_NAME");
	}

	unless ($url =~ m{^https://[A-Za-z0-9][A-Za-z0-9.:-]*(?:/[^\s]*)?$}) {
		push(@errormessages, _('The URL of the custom list is invalid. Only HTTPS URLs are supported.'));
		&UI::Validate::mark("CUSTOM_LIST_URL");
	}

	if (grep { ($_->{'url'} || "") eq $url } @{ $custom_dnsbl }) {
		push(@errormessages, _('A custom list with this URL already exists.'));
		&UI::Validate::mark("CUSTOM_LIST_URL");
	}

	unless (@errormessages) {
		my $zone = "custom-" . substr(sha256_hex($url), 0, 16) . ".rpz";
		my $entry = {
			name        => $name,
			zone        => $zone,
			primary     => "localhost",
			description => ($description || _('Custom RPZ List')),
			license     => $license,
			url         => $url,
			custom      => JSON::PP::true,
		};

		push(@{ $custom_dnsbl }, $entry);
		&write_custom_lists($custom_dnsbl_json_file, $custom_dnsbl);
		push(@{ $dnsbl }, $entry);

		# Enable the new list right away.
		&General::readhasharray("$settings_file", \%settings, 1) if (-f "$settings_file");
		$settings{$zone} = [ "on", "", "", "", "" ];
		&General::writehasharray("$settings_file", \%settings, 1);

		&General::system_background("/usr/local/bin/dnsctrl", "sync-rpzs");
		push(@infomessages, _('Custom list added') . ": $name");
	}

# Delete a custom RPZ feed.
} elsif ($cgiparams{'ACTION'} eq "DELETE_CUSTOM_LIST") {
	my $zone = $cgiparams{'ZONE'} || "";
	my ($item) = grep { $_->{'custom'} && $_->{'zone'} eq $zone } @{ $custom_dnsbl };

	if ($item) {
		@{ $custom_dnsbl } = grep { $_->{'zone'} ne $zone } @{ $custom_dnsbl };
		&write_custom_lists($custom_dnsbl_json_file, $custom_dnsbl);

		&General::readhasharray("$settings_file", \%settings, 1) if (-f "$settings_file");
		delete($settings{$zone});
		&General::writehasharray("$settings_file", \%settings, 1);

		# Remove the downloaded zone and its update metadata. The zone
		# name comes from custom_dnsbl.json, so only ever use it as a
		# plain file name.
		if ($zone =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/) {
			unlink("${rpz_directory}/${zone}.zone");
			unlink("${rpz_directory}/.${zone}.last-attempt");
			unlink("${rpz_directory}/.${zone}.etag");
		}

		@{ $dnsbl } = grep { $_->{'zone'} ne $zone } @{ $dnsbl };

		&General::system_background("/usr/local/bin/dnsctrl", "reload");
		push(@infomessages, _('Custom list deleted') . ": " . $item->{'name'});
	} else {
		push(@errormessages, _('The custom list could not be found.'));
	}

# Save settings on main page.
} elsif ($cgiparams{'ACTION'} eq _('Save')) {
	my %tmphash;

	# Read-in settings file.
	&General::readhasharray("$settings_file", \%settings, 1);

	# Loop through the list of known blocklists.
	foreach my $list (@{ $dnsbl }) {
		# Assign stored or default values.
		my $zone = $list->{'zone'};
		my $enabled = $cgiparams{$zone} || "";

		# Treat anything else than "on" as disabled.
		$enabled = "" unless ($enabled eq "on");

		my $comment = $settings{$zone}[1] || "";
		my $enabled_zones = $settings{$zone}[2] || "";
		my $custom_acl = $settings{$zone}[3] || "";
		my $rest = $settings{$zone}[4] || "";

		# Store the current list and the assigned array values in the temporary hash.
		$tmphash{$zone} = [ "$enabled", "$comment", "$enabled_zones", "$custom_acl", "$rest" ];
	}

	# Write config hash.
	&General::writehasharray("$settings_file", \%tmphash, 1);

	# Sync RPZs
	&General::system_background("/usr/local/bin/dnsctrl", "sync-rpzs");

# Save changed zone ACL
} elsif ($cgiparams{'ACTION'} eq _('Update')) {
	my %tmphash;

	# The list information can be edited for custom lists. Built-in
	# lists only allow changing the ACL.
	my $old_zone = $cgiparams{'ZONE'} || "";
	my $new_name = $cgiparams{'LIST_NAME'} || "";
	my $new_zone = $cgiparams{'LIST_ZONE'} || "";
	my $new_primary = $cgiparams{'LIST_PRIMARY'} || "";
	my $new_description = $cgiparams{'LIST_DESCRIPTION'} || "";
	my $new_license = $cgiparams{'LIST_LICENSE'} || "";
	my $new_url = $cgiparams{'LIST_URL'} || "";

	for ($new_name, $new_zone, $new_primary, $new_description, $new_license, $new_url) {
		s/^\s+|\s+$//g;
	}

	my $edited_list = &get_list($old_zone);

	# Built-in catalogue metadata is read-only. Always use the trusted
	# values instead of accepting altered fields from a forged POST
	# request.
	if ($edited_list && !$edited_list->{'custom'}) {
		$new_name = $edited_list->{'name'};
		$new_zone = $edited_list->{'zone'};
		$new_primary = $edited_list->{'primary'};
		$new_description = $edited_list->{'description'};
		$new_license = $edited_list->{'license'};
	}

	if ($edited_list) {
		unless ($new_name) {
			push(@errormessages, _('A name for the list is required.'));
			&UI::Validate::mark("LIST_NAME");
		}

		unless ($new_zone =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/) {
			push(@errormessages, _('The zone of the list is invalid.'));
			&UI::Validate::mark("LIST_ZONE");
		}

		unless ($new_primary) {
			push(@errormessages, _('A primary server for the list is required.'));
			&UI::Validate::mark("LIST_PRIMARY");
		}

		if (($new_zone ne $old_zone) && grep { $_->{'zone'} eq $new_zone } @{ $dnsbl }) {
			push(@errormessages, _('A list with this zone already exists.'));
			&UI::Validate::mark("LIST_ZONE");
		}

		if ($edited_list->{'custom'}) {
			unless ($new_url =~ m{^https://[A-Za-z0-9][A-Za-z0-9.:-]*(?:/[^\s]*)?$}) {
				push(@errormessages, _('The URL of the custom list is invalid. Only HTTPS URLs are supported.'));
				&UI::Validate::mark("LIST_URL");
			}

			if (grep { $_->{'zone'} ne $old_zone && ($_->{'url'} || "") eq $new_url } @{ $custom_dnsbl }) {
				push(@errormessages, _('A custom list with this URL already exists.'));
				&UI::Validate::mark("LIST_URL");
			}
		}
	}

	# Assign ACL to arrays.
	my @enabled_zones = split(/\|/, $cgiparams{'ENABLED_ZONES'});
	my @custom_acl = split(/\s+/, $cgiparams{'CUSTOM_ACL'});

	# Check if the list is known.
	unless (defined($edited_list)) {
		push(@errormessages, _('Invalid Input'));
		&UI::Validate::mark("ZONE");
	}

	# Check if the given network zones are valid.
	foreach my $enabled_zone (@enabled_zones) {
		# Convert the current processed enabled zone into lower case format.
		my $enabled_zone_lc = lc($enabled_zone);

		# Check if the zone is known (red cannot be selected).
		unless (($enabled_zone_lc ne "red") && (grep { $_ eq $enabled_zone_lc } @network_zones)) {
			# Display error message about unknown network zone.
			push(@errormessages, "@{[ &Header::escape($enabled_zone) ]} - @{[ _('Unknown Network Zone') ]}");
			&UI::Validate::mark("ENABLED_ZONES");
		}
	}

	# Check if the given custom ACL addresses/networks are valid.
	foreach my $address (@custom_acl) {
		next unless($address);

		if (!&Network::check_ip_address_or_subnet($address)) {
			push(@errormessages, "@{[ &Header::escape($address) ]} - @{[ _('Invalid host address or subnet.') ]}");
			&UI::Validate::mark("CUSTOM_ACL");
		}
	}

	# Normalize all networks
	@custom_acl = &Network::normalize_networks(@custom_acl);

	# Only go further, if there was no error message.
	unless (scalar @errormessages) {
		# Read-in settings file.
		&General::readhasharray("$settings_file", \%settings, 1);

		# Assign nice human read-able variables.
		my $zone = $old_zone;
		my $enabled = $settings{$zone}[0];
		my $comment = $settings{$zone}[1];
		my $enabled_zones = join("|", @enabled_zones);
		my $custom_acl = join("|", @custom_acl);
		my $rest = $settings{$zone}[4];

		# Copy stored settings into temporary hash.
		%tmphash = %settings;

		# Update the values in the temporay hash. The zone of a custom
		# list can be renamed, so drop the old entry.
		delete($tmphash{$zone}) if ($new_zone ne $zone);
		$tmphash{$new_zone} = [ "$enabled", "$comment", "$enabled_zones", "$custom_acl", "$rest" ];

		# Write the new ACL settings to settings file.
		&General::writehasharray("$settings_file", \%tmphash, 1);

		# Only custom catalogue metadata may be changed.
		if ($edited_list->{'custom'}) {
			my $old_url = $edited_list->{'url'} || "";

			foreach my $item (@{ $custom_dnsbl }) {
				next unless ($item->{'zone'} eq $old_zone);

				$item->{'name'} = $new_name;
				$item->{'zone'} = $new_zone;
				$item->{'primary'} = $new_primary;
				$item->{'description'} = $new_description;
				$item->{'license'} = $new_license;
				$item->{'url'} = $new_url;
				delete($item->{'update_interval'});
				last;
			}

			&write_custom_lists($custom_dnsbl_json_file, $custom_dnsbl);

			# Force a fresh download if the feed has moved. Both zone
			# names have been validated above / when the list was
			# created, but check the old one again before using it
			# as a file name.
			if (($new_url ne $old_url || $new_zone ne $old_zone) &&
					($old_zone =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/)) {
				unlink("${rpz_directory}/.${old_zone}.last-attempt");
				unlink("${rpz_directory}/.${old_zone}.etag");
			}
		}

		if (($new_zone ne $old_zone) &&
				($old_zone =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/) &&
				(-f "${rpz_directory}/${old_zone}.zone")) {
			rename("${rpz_directory}/${old_zone}.zone", "${rpz_directory}/${new_zone}.zone");
		}

		# Sync RPZs. This also reloads DNS, and picks up a changed
		# custom feed right away.
		&General::system_background("/usr/local/bin/dnsctrl", "sync-rpzs");
		push(@infomessages, ($edited_list->{'custom'} ? _('Custom list updated') : _('Access control updated')) . ": $new_name");
	}

# Save changed custom domains to allow or block
} elsif ($cgiparams{'CUSTOM_DOMAINS'} eq _('Save')) {
	my @cgi_allowed_domains;
	my @cgi_blocked_domains;
	my @ascii_allowed_domains;
	my @ascii_blocked_domains;

	# Get the current configured custom domains to allow or block
	&General::readhasharray("$custom_domains_file", \%custom_domains, 1) if (-f "$custom_domains_file");

	# Grab custom configured domains and assign them to the corresponding arrays.
	@custom_allowed_domains = @{ $custom_domains{"CUSTOM_ALLOWED_DOMAINS"} } if ($custom_domains{"CUSTOM_ALLOWED_DOMAINS"});
	@custom_blocked_domains = @{ $custom_domains{"CUSTOM_BLOCKED_DOMAINS"} } if ($custom_domains{"CUSTOM_BLOCKED_DOMAINS"});

	# Assign the posted domains from cgi to the corresponding arrays.
	@cgi_allowed_domains = split(/\s+/, $cgiparams{"CUSTOM_ALLOWED_DOMAINS"});
	@cgi_blocked_domains = split(/\s+/, $cgiparams{"CUSTOM_BLOCKED_DOMAINS"});

	# Remove any duplicate entries from the arrays.
	@cgi_allowed_domains = &General::uniq(@cgi_allowed_domains);
	@cgi_blocked_domains = &General::uniq(@cgi_blocked_domains);

	# Check domains and convert into ascii format.
	my $errors = scalar @errormessages;
	@ascii_allowed_domains = &format_domains(\@cgi_allowed_domains, "ascii");
	&UI::Validate::mark("CUSTOM_ALLOWED_DOMAINS") if (scalar @errormessages > $errors);

	$errors = scalar @errormessages;
	@ascii_blocked_domains = &format_domains(\@cgi_blocked_domains, "ascii");
	&UI::Validate::mark("CUSTOM_BLOCKED_DOMAINS") if (scalar @errormessages > $errors);

	# Merge temporary merge both arrays for duplicate and valid check.
	my @ascii_merged = (@ascii_allowed_domains, @ascii_blocked_domains);

	# Check if there are duplicate entries on the merged list.
	# This assumes a domain which has been entered on both
	my $dup = &check_for_duplicates(@ascii_merged);

	# If a duplicate has been found, raise an error
	if ($dup) {
		push(@errormessages, "@{[ &Header::escape($dup) ]} - @{[ _('The domain cannot be allowed and blocked at the same time.') ]}");
		&UI::Validate::mark("CUSTOM_ALLOWED_DOMAINS", "CUSTOM_BLOCKED_DOMAINS");
	}

	# Check allowed domains
	foreach my $domain (@ascii_allowed_domains) {
		unless (&Network::check_fqdn($domain)) {
			push(@errormessages, "@{[ _('Invalid domain name.') ]}: @{[ &Header::escape($domain) ]}");
			&UI::Validate::mark("CUSTOM_ALLOWED_DOMAINS");
		}
	}

	# Check blocked domains
	foreach my $domain (@ascii_blocked_domains) {
		unless (&Network::check_fqdn($domain)) {
			push(@errormessages, "@{[ _('Invalid domain name.') ]}: @{[ &Header::escape($domain) ]}");
			&UI::Validate::mark("CUSTOM_BLOCKED_DOMAINS");
		}
	}

	# Check if a domain from the posted blocked domains array is allready part of
	# the saved allowed domains array
	$dup = &compare_arrays(\@custom_allowed_domains, \@ascii_blocked_domains);
	if ($dup) {
		push(@errormessages, "@{[ &Header::escape($dup) ]} - @{[ _('The domain cannot be allowed and blocked at the same time.') ]}");
		&UI::Validate::mark("CUSTOM_BLOCKED_DOMAINS");
	}

	# Check if a domain from the posted allowed domains array is allready part of
	# the saved blocked domains array.
	$dup = &compare_arrays(\@custom_blocked_domains, \@ascii_allowed_domains);
	if ($dup) {
		push(@errormessages, "@{[ &Header::escape($dup) ]} - @{[ _('The domain cannot be allowed and blocked at the same time.') ]}");
		&UI::Validate::mark("CUSTOM_ALLOWED_DOMAINS");
	}

	unless (scalar @errormessages) {
		my %tmp;

		# Assign the allowed and blocked domain arrays to the temporary hash
		foreach my $domain (@ascii_allowed_domains) {
			$tmp{$domain} = [ "allowed" ];
		}

		foreach my $domain (@ascii_blocked_domains) {
			$tmp{$domain} = [ "blocked" ];
		}

		# Save the domains
		&General::writehasharray("$custom_domains_file", \%tmp, 1);

		# Reload DNS
		&General::system_background("/usr/local/bin/dnsctrl", "reload");
	}
}

&Header::openpage(_('DNS Firewall'), 1, '');


# Display any error messages
&Header::errorbox(@errormessages);
&Header::infobox(map { &Header::escape($_) } @infomessages);

# Decide which page should be displayed (the editor is shown again after an error)
if (($cgiparams{'ACTION'} eq _('Edit')) ||
		(($cgiparams{'ACTION'} eq _('Update')) && scalar @errormessages && defined(&get_list($cgiparams{'ZONE'})))) {
	&show_edit_zone();
} elsif (($cgiparams{'ACTION'} eq _('Add')) ||
		(($cgiparams{'ACTION'} eq _('Add Custom List')) && scalar @errormessages)) {
	&show_add_custom_list();
} else {
	&show_mainpage();
}

&Header::closepage();

#
## Function to display the main page.
#
sub show_mainpage() {
	# Show what has been submitted if the custom domains were rejected
	my $domains_rejected = (($cgiparams{'CUSTOM_DOMAINS'} eq _('Save')) && scalar @errormessages);

	# Read-in settings file
	&General::readhasharray("$settings_file", \%settings, 1);

	# Read-in custom allow and blocklist file.
	&General::readhasharray("$custom_domains_file", \%custom_domains, 1) if (-f "$custom_domains_file");

	# Grab the list elements and assign them to the corresponding arrays
	if (%custom_domains) {
		foreach my $domain (keys %custom_domains) {
			my $status = $custom_domains{$domain}[0];

			if ($status eq "allowed") {
				push(@custom_allowed_domains, &format_domain_to_unicode($domain));
			} elsif ($status eq "blocked") {
				push(@custom_blocked_domains, &format_domain_to_unicode($domain));
			}
		}
	}

	&Header::openbox('100%', 'center', _('Lists'));

	my $table = UI::Table->new(
		columns => [
			{ align => "center", html => 1 },
			{ html => 1 },
			{ html => 1 },
		],
		header => 0,
	);

	# Loop through the available blocklists.
	foreach my $list (@{ $dnsbl }) {
		my $zone = $list->{"zone"};
		my $zone_html = &Header::escape($zone);

		my @actions = (
			{ action => _('Edit'), image => "edit", hidden => { ZONE => $zone } },
		);

		# Custom lists can be deleted again.
		if ($list->{'custom'}) {
			push(@actions, {
				action  => "DELETE_CUSTOM_LIST",
				image   => "delete",
				title   => _('Delete Custom List'),
				confirm => _('Do you really want to delete this custom list?'),
				hidden  => { ZONE => $zone },
			});
		}

		$table->add_row([
			"<input type='checkbox' form='main' name='$zone_html' id='$zone_html' value='on' @{[ &Header::checked($settings{$zone}[0] eq 'on') ]}>",
			"<strong>" . &Header::escape($list->{"name"}) . "</strong>",
			&Header::escape($list->{"description"}) .
				"<br><small><strong>" . &Header::escape(_('Updated')) . ":</strong> " .
				&Header::escape(&get_zone_download_date($zone)) . "</small>",
		],
			actions => \@actions,
		);
	}

	print $table->render();

	# The checkboxes in the table belong to this form
	my $form = UI::Form->new(id => "main");

	$form->submit_to(_('Add'), hidden => { ACTION => _('Add') });
	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();

	# Section for custom allow and blocklist.
	&Header::openbox('100%', 'center', _('Custom Block and Allow List'));

	my $form = UI::Form->new();

	$form->textarea("CUSTOM_BLOCKED_DOMAINS", _('Blocked Domains (one per line)'),
		value => $domains_rejected ? $cgiparams{'CUSTOM_BLOCKED_DOMAINS'} : join("\n", @custom_blocked_domains), rows => 8);
	$form->textarea("CUSTOM_ALLOWED_DOMAINS", _('Allowed Domains (one per line)'),
		value => $domains_rejected ? $cgiparams{'CUSTOM_ALLOWED_DOMAINS'} : join("\n", @custom_allowed_domains), rows => 8);

	$form->submit(_('Save'), name => "CUSTOM_DOMAINS");

	print $form->render();

	&Header::closebox();
}

#
## Function to add a custom RPZ feed.
#
sub show_add_custom_list() {
	&Header::openbox('100%', 'center', _('Add Custom List'));

	my $form = UI::Form->new();

	$form->text("CUSTOM_LIST_NAME", _('Name'),
		value => $cgiparams{'CUSTOM_LIST_NAME'}, required => 1, maxlength => 80);
	$form->text("CUSTOM_LIST_URL", _('URL'), type => "url",
		value => $cgiparams{'CUSTOM_LIST_URL'}, required => 1,
		placeholder => "https://example.org/list.rpz");
	$form->text("CUSTOM_LIST_DESCRIPTION", _('Description'),
		value => $cgiparams{'CUSTOM_LIST_DESCRIPTION'}, maxlength => 200);
	$form->text("CUSTOM_LIST_LICENSE", _('License'),
		value => $cgiparams{'CUSTOM_LIST_LICENSE'}, maxlength => 100);

	$form->row(undef, "<p>" . &Header::escape(_('The URL must point to an RPZ zone file which is downloaded over HTTPS and kept up to date automatically.')) . "</p>");

	$form->submit_to(_('Back'));
	$form->submit(_('Add Custom List'));

	print $form->render();

	&Header::closebox();
}

#
## Function to show section to edit the zone ACL.
#
sub show_edit_zone() {
	# Get the requested zone.
	my $zone = $cgiparams{'ZONE'};

	# Fetch the list
	my $list = &get_list($zone);

	# Fail if we could not find the list
	die "Unknown list: $zone" unless (defined $list);

	# Read-in settings file.
	&General::readhasharray("$settings_file", \%settings, 1);

	# Grab the configured ACL settings.
	my @enabled_zones = split(/\|/, $settings{$zone}[2]);
	my $custom_acl = join("\n", split(/\|/, $settings{$zone}[3]));

	# After an error show what has been submitted
	if (($cgiparams{'ACTION'} eq _('Update')) && scalar @errormessages) {
		@enabled_zones = split(/\|/, $cgiparams{'ENABLED_ZONES'});
		$custom_acl = $cgiparams{'CUSTOM_ACL'};
	}

	&Header::openbox('100%', 'center', $list->{"name"});

	my %zone_names = (
		'green'  => _('GREEN'),
		'blue'   => _('BLUE'),
		'orange' => _('ORANGE'),
	);

	my $form = UI::Form->new(hidden => { ZONE => $zone });

	# The information of a custom list can be edited. For built-in
	# lists it is shown read-only.
	my $readonly = $list->{'custom'} ? 0 : 1;
	my %values = (
		LIST_NAME        => $list->{'name'},
		LIST_ZONE        => $list->{'zone'},
		LIST_PRIMARY     => $list->{'primary'},
		LIST_URL         => $list->{'url'},
		LIST_DESCRIPTION => $list->{'description'},
		LIST_LICENSE     => $list->{'license'},
	);

	# After an error show what has been submitted for a custom list
	if ($list->{'custom'} && ($cgiparams{'ACTION'} eq _('Update')) && scalar @errormessages) {
		foreach my $field (keys %values) {
			$values{$field} = $cgiparams{$field} if (defined $cgiparams{$field});
		}
	}

	$form->heading(_('List Information'));

	$form->text("LIST_NAME", _('Name'),
		value => $values{'LIST_NAME'}, required => 1, maxlength => 80, readonly => $readonly);
	$form->text("LIST_ZONE", _('Zone'),
		value => $values{'LIST_ZONE'}, required => 1, maxlength => 253, readonly => $readonly);
	$form->text("LIST_PRIMARY", _('Primary Server'),
		value => $values{'LIST_PRIMARY'}, required => 1, maxlength => 253, readonly => $readonly);

	if ($list->{'custom'}) {
		$form->text("LIST_URL", _('URL'), type => "url",
			value => $values{'LIST_URL'}, required => 1, maxlength => 2048);
	}

	$form->text("LIST_DESCRIPTION", _('Description'),
		value => $values{'LIST_DESCRIPTION'}, maxlength => 200, readonly => $readonly);
	$form->text("LIST_LICENSE", _('License'),
		value => $values{'LIST_LICENSE'}, maxlength => 100, readonly => $readonly);

	unless ($list->{'custom'}) {
		$form->row(undef, "<p>" . &Header::escape(_('This is a built-in list. Its information cannot be changed.')) . "</p>");
	}

	$form->heading(_('Access Control'));

	$form->row(undef, "<p>" . &Header::escape(_('By default, the blocking will apply to the entire network. You may configure only a few network zones, hosts or subnets where this category will be applied.')) . "</p>");

	# All network zones except red
	$form->select("ENABLED_ZONES", _('Network Zone'), size => 6, multiple => 1,
		selected => \@enabled_zones,
		options  => [ map { [ uc($_), $zone_names{$_} ] } grep { $_ ne "red" } @network_zones ]);

	$form->textarea("CUSTOM_ACL", _('Custom Source'), rows => 9,
		value => $custom_acl,
		placeholder => "1.2.3.4\n10.0.0.0/255.255.255.0\n192.168.0.0/24");

	$form->submit(_('Back'), name => undef, formnovalidate => 1);
	$form->submit(_('Update'));

	print $form->render();

	&Header::closebox();
}

# Writes the custom lists to custom_dnsbl.json.
sub write_custom_lists($$) {
	my ($filename, $lists) = @_;

	my $json = JSON::PP->new->utf8->pretty->canonical->encode($lists);

	&General::write_file($filename, { mode => 0644 }, $json)
		or die "Unable to write $filename: $!";
}

# Returns when the downloaded zone file last changed. The zone file
# itself is authoritative: it is only rewritten when a new version of
# the list is downloaded, so its timestamp does not move on a check
# which finds nothing new. The update metadata is only a fallback for
# lists whose zone file is missing.
sub get_zone_download_date($) {
	my ($zone) = @_;

	return _('Not downloaded yet')
		unless (defined $zone && $zone =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/);

	foreach my $file ("${rpz_directory}/${zone}.zone",
			"${rpz_directory}/.${zone}.etag",
			"${rpz_directory}/.${zone}.last-attempt") {
		next unless (-f $file);

		my $mtime = (stat($file))[9];

		# Ignore timestamps at the Unix epoch, which are used as a
		# placeholder for zones which have never been downloaded.
		next unless ($mtime && $mtime > 86400);

		my ($sec, $min, $hour, $mday, $mon, $year) = localtime($mtime);

		return sprintf("%04d-%02d-%02d %02d:%02d:%02d",
			$year + 1900, $mon + 1, $mday, $hour, $min, $sec);
	}

	return _('Not downloaded yet');
}

sub get_list($) {
	my $zone = shift;

	return undef unless (defined $zone);

	foreach my $list (@{ $dnsbl }) {
		return $list if (defined $list->{"zone"} && $list->{"zone"} eq $zone);
	}

	return undef;
}

sub check_for_duplicates (@) {
	my @array = @_;
	my $lastelement;

	# Sort and loop through the given array.
	foreach my $element (sort(@array)) {
		# Check if the current element is the same than the last one.
		return $element if ($element eq $lastelement);

		# Store last processed element.
		$lastelement = $element;
	}
}

sub compare_arrays (\@\@) {
	my ($data, $test) = @_;

	my @data = @{ $data };
	my @test = @{ $test };

	# Early exit if there are no entries in one of the given arrays.
	return unless (@data);
	return unless (@test);

	# Loop through the content of the test array and check
	# if the current processed element is part of the data array.
	foreach my $element (@test) {
		if (grep { $_ eq $element } @data) {
			return "$element";
		}
	}
}

sub format_domains(\@$) {
	my ($arrayref, $format) = @_;
	my @formated_domains;

	# Deref and assign array.
	my @domains = @{ $arrayref };

	# Exit if not data passed.
	return unless (@domains);

	# Loop through the given domains array.
	foreach my $domain (@domains) {
		my $formated_domain;

		# Check the output format and convert the domain into requested format.
		if ($format eq "ascii") {
			$formated_domain = &format_domain_to_ascii($domain);
		} elsif ($format eq "unicode") {
			$formated_domain = &format_domain_to_unicode($domain);
		} else {
			# Unknown format requested.
			return;
		}

		# Check if the domain could be converted.
		if ($formated_domain) {
			# Add the converted domain to the array of ascii domains.
			push(@formated_domains, $formated_domain);
		} else {
			# Add the invalid domain to the array of error messages.
			push(@errormessages, "@{[ &Header::escape($domain) ]} - @{[ _('Invalid domain name.') ]}");
		}
	}

	return @formated_domains;
}

sub format_domain_to_ascii($) {
	my ($domain) = @_;
	my $ascii;
	my $ret;

	# Early exit on empty input.
	return unless($domain);

	# Spit the given domain name into parts.
	my @parts = split(/\./, $domain);

	# Exit if the given domain does not contain at least one dot.
	return if(scalar(@parts) < 2);

	# Use the perl module to convert the domain into the idn ascii format.
	$ascii = &Net::LibIDN2::idn2_to_ascii_8($domain, "", $ret);

	# Check if an error occured.
	if ($ret) {
		# Get the error message.
		my $error = &Net::LibIDN2::idn2_strerror($ret);

		push(@errormessages, "@{[ &Header::escape($domain) ]} - LibIDN2: @{[ &Header::escape($error) ]}");
	}

	# Exit if the given domain could not be converted.
	return unless($ascii);

	# Return the converted domain.
	return $ascii;
}

sub format_domain_to_unicode($) {
	my ($ascii) = @_;
	my $unicode;
	my $ret;

	# Exit if no input has been given.
	return unless($ascii);

	# Convert the idn_ascii formated domain back to unicode and return it.
	$unicode = &Net::LibIDN2::idn2_to_unicode_88($ascii, $ret);

	# Check if an error occured.
	if ($ret) {
		# Get the error message.
		my $error = &Net::LibIDN2::idn2_strerror($ret);

		push(@errormessages, "@{[ &Header::escape($ascii) ]} - LibIDN2: @{[ &Header::escape($error) ]}");
	}

	return $unicode;
}
