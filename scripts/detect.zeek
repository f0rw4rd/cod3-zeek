##! CODESYS V3 detections.
##!
##! Always-on notices flag suspicious behaviour: probing, reconnaissance,
##! insecure devices, unauthenticated changes, password guessing, weak
##! authentication and protocol abuse. Change-tracking notices (PLC stop,
##! program download, variable writes, user management, ...) for
##! authenticated sessions are opt-in via CODESYS::notice_changes, because
##! those are routine engineering work; they are always in codesys.log.

@load base/frameworks/notice
@load ./main

module CODESYS;

export {
	redef enum Notice::Type += {
		## A channel was opened and closed without carrying any service
		## request: a probe or client fingerprinting.
		Channel_Open,
		## A client made the device identify itself (name service or
		## GetTargetIdent) without creating a device session: banner grab.
		Recon_TargetIdent,
		## The device runs without user management (login answered
		## ERR_ACTIVATE_USERMGMT 0x46 or ERR_NO_USERMGMT 0x47).
		InsecureDevice,
		## A device user was created on a session with no authenticated
		## user (e.g. the factory first-connect bootstrap).
		UserAdded,
		## A state-changing service succeeded on a session with no
		## authenticated user.
		Unauthenticated_Control,
		## Repeated failed logins from one client to one device.
		Password_Guessing,
		## A successful login after repeated failures.
		Password_Guessing_Success,
		## A successful plain or XOR login: credentials are recoverable from
		## the wire (CVE-2019-9013 class).
		Weak_Authentication,
		## Many unknown service group / command replies: service probing.
		Service_Enumeration,
		## One host sent name-service queries to many devices.
		Discovery_Sweep,
		## The runtime refused a channel (pool exhausted / rejected).
		Channel_Rejected,
		## A client asked a gateway (TCP 1217) to scan for runtimes and
		## opened no channel: network reconnaissance through the gateway.
		Recon_GatewayResolve,
		## A gateway refused to open a channel to a node (no route, unknown
		## node, ...): often a client probing node addresses.
		Gateway_Channel_Refused,
		## Malformed or inconsistent protocol data (bad CRC, broken tags, ...).
		Protocol_Anomaly,
		## A client data block arrived while many lower blocks of the same
		## channel were still missing: the out-of-order block store attack
		## (CVE-2026-127148, CODESYS advisory 2026-17). Pre-authentication.
		Out_Of_Order_Block,
		## A login or state-changing service from a host outside
		## CODESYS::engineering_hosts (only when that set is configured).
		Unauthorized_Engineering_Host,

		# --- change tracking (opt-in: CODESYS::notice_changes) ---
		## Start / stop / reset / operating mode / reset origin / delete app.
		PLC_State_Change,
		## Download, online change, boot project, application creation.
		Program_Change,
		## Application content / project read from the device.
		Program_Read,
		## Breakpoints, set next statement, single cycle, flow control, traces.
		Debug_Activity,
		## Variable write / force / force-list changes.
		Variable_Write,
		## Device user / group / rights changes and credential-store export.
		User_Management_Change,
		## Settings, certificates, I/O binding, licensing, symbol rights.
		Config_Change,
		## File written, deleted, renamed or directory changed on the device.
		File_Change,
		## PLC shell command executed.
		PLC_Shell_Command,
	};

	## Raise change-tracking notices for authenticated sessions too.
	option notice_changes = F;

	## Hosts allowed to log in to / change CODESYS devices. Empty disables
	## Unauthorized_Engineering_Host.
	option engineering_hosts: set[subnet] = {};

	## A gateway network scan (RESOLVE) is reconnaissance only when the
	## client opens no channel through that gateway within this window
	## (the IDE scans on its own connection, then connects).
	const gateway_scan_window = 5 min &redef;

	## Failed logins up to this long after a successful one (same client and
	## device) still count with the failures before it: parallel attempts
	## arrive in no fixed order.
	option login_race_window = 2 sec;

	## Changes that raise their notice even on an authenticated session and
	## without notice_changes: they replace, remove or halt the control
	## program. Empty this set to silence them in busy engineering networks.
	option critical_changes: set[count, count] = {
		[1, 4],     # Device.RESET_ORIGIN (factory reset)
		[2, 4],     # App.DELETE_APP
		[2, 5],     # App.DOWNLOAD
		[2, 6],     # App.ONLINE_CHANGE
		[2, 7],     # App.DEVICE_DOWNLOAD
		[2, 17],    # App.STOP
		[2, 18],    # App.RESET
		[2, 48],    # App.DOWNLOAD_COMPACT
		[2, 52],    # App.DOWNLOAD_ENCRYPTED
	};

	## Lower client data blocks that may be outstanding on one channel
	## before Out_Of_Order_Block. Benign IDE sessions peak at 2 (retransmit
	## races); the public bounded detector reaches 30. Keep it well below 30.
	option ooo_block_threshold = 8;

	## Raise Recon_TargetIdent for UDP name-service queries as well
	## (the IDE's "Scan network" uses them legitimately).
	option recon_on_udp = F;

	## Failed logins (client -> device) within guessing_interval that make
	## up Password_Guessing.
	option guessing_threshold = 5;
	option guessing_interval = 10 min;

	## Unknown-group/command replies (client -> device) for Service_Enumeration.
	option enumeration_threshold = 10;
	option enumeration_interval = 10 min;

	## Distinct devices queried by one host for Discovery_Sweep.
	option sweep_threshold = 20;
	option sweep_interval = 10 min;

	## Analyzer anomalies that do not raise Protocol_Anomaly (they occur
	## naturally when a capture starts mid-stream).
	option ignored_anomalies: set[string] = { "channel_continuation_without_first", "channel_fragment_abandoned" };

	## [group, command] -> change category for state-changing services.
	## The category names a change-tracking notice type above.
	const changes: table[count, count] of Notice::Type = {
		# Device
		[1, 4] = PLC_State_Change,       # RESET_ORIGIN
		[1, 6] = PLC_State_Change,       # SET_OPERATING_MODE
		# App
		[2, 3] = Program_Change,         # CREATE_APP
		[2, 4] = PLC_State_Change,       # DELETE_APP
		[2, 5] = Program_Change,         # DOWNLOAD
		[2, 6] = Program_Change,         # ONLINE_CHANGE
		[2, 7] = Program_Change,         # DEVICE_DOWNLOAD
		[2, 16] = PLC_State_Change,      # START
		[2, 17] = PLC_State_Change,      # STOP
		[2, 18] = PLC_State_Change,      # RESET
		[2, 19] = Debug_Activity,        # SET_BP
		[2, 21] = Debug_Activity,        # DELETE_BP
		[2, 25] = Debug_Activity,        # SET_NEXT_STATEMENT
		[2, 32] = Variable_Write,        # RELEASE_FORCE_LIST
		[2, 34] = PLC_State_Change,      # SINGLE_CYCLE
		[2, 35] = Program_Change,        # CREATE_BOOT_PROJECT
		[2, 36] = PLC_State_Change,      # REINIT_APP
		[2, 38] = PLC_State_Change,      # LOAD_BOOT_APPLICATION
		[2, 39] = Program_Change,        # REGISTER_BOOT_APPLICATION
		[2, 48] = Program_Change,        # DOWNLOAD_COMPACT
		[2, 52] = Program_Change,        # DOWNLOAD_ENCRYPTED
		[2, 53] = Program_Read,          # READ_APPLICATION_CONTENT
		# Settings
		[6, 7] = Config_Change,          # WRITE
		# FileTransfer
		[8, 2] = File_Change,            # START_DOWNLOAD (write to device)
		[8, 3] = File_Change,            # RESTART_DOWNLOAD
		[8, 14] = File_Change,           # DELETE_FILE
		[8, 15] = File_Change,           # RENAME_FILE
		[8, 16] = File_Change,           # CREATE_DIRECTORY
		[8, 17] = File_Change,           # DELETE_DIRECTORY
		# IecVarAccess
		[9, 4] = Variable_Write,         # WRITE_VAR_LIST
		[9, 13] = Config_Change,         # WRITE_SYMBOL_SET_RIGHTS
		# IoMgr
		[11, 2] = Config_Change,         # IDENTIFY
		[11, 3] = Config_Change,         # NOMINATE
		# User / rights management
		[12, 2] = User_Management_Change,
		[12, 4] = User_Management_Change,
		[12, 5] = User_Management_Change,
		[12, 6] = User_Management_Change,
		[12, 7] = User_Management_Change,
		[12, 8] = User_Management_Change,
		[12, 9] = User_Management_Change,
		[12, 10] = User_Management_Change,
		[12, 11] = User_Management_Change,
		[12, 12] = User_Management_Change,
		[12, 13] = User_Management_Change,
		[12, 14] = User_Management_Change,
		[12, 15] = User_Management_Change,
		[12, 16] = User_Management_Change,   # EXPORT_USER_MGMT
		[12, 17] = User_Management_Change,
		# TraceMgr
		[15, 2] = Debug_Activity,
		[15, 3] = Debug_Activity,
		[15, 10] = Debug_Activity,
		[15, 11] = Debug_Activity,
		# PLCShell
		[17, 1] = PLC_Shell_Command,
		# AppBP
		[18, 0x13] = Debug_Activity,
		[18, 0x15] = Debug_Activity,
		[18, 0x19] = Debug_Activity,
		[18, 0x22] = Debug_Activity,
		[18, 0x32] = Debug_Activity,
		[18, 0x39] = Debug_Activity,
		[18, 0x40] = Debug_Activity,
		# AppForce
		[19, 0x20] = Variable_Write,     # CLEAR_FORCE
		# Redundancy
		[20, 1] = PLC_State_Change,
		[20, 5] = PLC_State_Change,
		[20, 6] = PLC_State_Change,
		[20, 7] = PLC_State_Change,
		[20, 8] = PLC_State_Change,
		[20, 9] = PLC_State_Change,
		# Monitoring2
		[27, 2] = Variable_Write,        # WRITE
		[27, 3] = Variable_Write,        # FORCE
		# CodeMeter
		[29, 3] = Config_Change,
		[29, 4] = Config_Change,
		# X509 certificate agent
		[34, 1] = Config_Change,
		[34, 3] = Config_Change,
		[34, 4] = Config_Change,
		[34, 7] = Config_Change,
		[34, 8] = Config_Change,
		[34, 10] = Config_Change,
		[34, 11] = Config_Change,        # EXPORT_PKCS12 (private key)
		[34, 12] = Config_Change,
		[34, 15] = Config_Change,
		[34, 17] = Config_Change,
	} &redef;

	## Services that create a device user.
	const user_add_commands: set[count, count] = { [12, 5], [12, 9] } &redef;
}

const ERR_PENDING = 0x000a;
const ERR_L7_UNKNOWNCMDGROUP = 0x0301;
const ERR_L7_UNKNOWNCMD = 0x0302;

# ---------------------------------------------------------------------------
# Cross-connection correlation. Workers see only their share of connections,
# so observations that are counted across connections are events: handled
# locally on a standalone Zeek, published to the manager in a cluster.
# ---------------------------------------------------------------------------

export {
	## Connection an observation came from.
	type Where: record {
		uid: string;
		id: conn_id;
	};

	## Observations counted across connections. Raised locally on a
	## standalone node; in a cluster, workers publish them to the manager,
	## which keeps the counters and raises the notices.
	global obs_login_failed: event(w: Where, client: addr, device: addr, detail: string);
	global obs_login_ok: event(w: Where, client: addr, device: addr, detail: string);
	global obs_unknown_command: event(w: Where, client: addr, device: addr);
	global obs_name_query: event(src: addr, dst: addr);
	global obs_gateway_scan: event(w: Where);
	global obs_gateway_channel: event(client: addr, gw: addr);
}

function where(c: connection): Where
	{
	return Where($uid=c$uid, $id=c$id);
	}

function fwd_login_failed(c: connection, client: addr, device: addr, detail: string)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_login_failed, where(c), client, device, detail);
@else
	event obs_login_failed(where(c), client, device, detail);
@endif
	}

function fwd_login_ok(c: connection, client: addr, device: addr, detail: string)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_login_ok, where(c), client, device, detail);
@else
	event obs_login_ok(where(c), client, device, detail);
@endif
	}

function fwd_unknown_command(c: connection, client: addr, device: addr)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_unknown_command, where(c), client, device);
@else
	event obs_unknown_command(where(c), client, device);
@endif
	}

function fwd_name_query(src: addr, dst: addr)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_name_query, src, dst);
@else
	event obs_name_query(src, dst);
@endif
	}

function fwd_gateway_scan(c: connection)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_gateway_scan, where(c));
@else
	event obs_gateway_scan(where(c));
@endif
	}

function fwd_gateway_channel(client: addr, gw: addr)
	{
@if ( Cluster::is_enabled() )
	Cluster::publish(Cluster::manager_topic, obs_gateway_channel, client, gw);
@else
	event obs_gateway_channel(client, gw);
@endif
	}

function engineering_host_ok(h: addr): bool
	{
	if ( |engineering_hosts| == 0 )
		return T;
	for ( sn in engineering_hosts )
		if ( h in sn )
			return T;
	return F;
	}

function svc_name(info: Info): string
	{
	return fmt("%s/%s", info$service, info$command);
	}

event CODESYS::transaction(c: connection, info: Info, req: Service, rep: Service, has_reply: bool)
	{
	local g = info$group_id;
	local cmd = info$command_id;
	local client = info$client;
	local device = info$device;
	local result = info?$result ? info$result : 0;
	local pending = info?$result && result == ERR_PENDING;
	local ok = has_reply && ! pending && result == 0;
	local who = info?$user ? fmt("user '%s'", info$user)
	            : (info$auth_known ? "no authenticated user" : "a session whose login was not observed");

	# --- Device login ---
	if ( g == 1 && cmd == 2 && has_reply && ! pending && info?$result )
		{
		if ( result == 0x46 || result == 0x47 )
			NOTICE([$note=InsecureDevice, $conn=c, $src=client, $dst=device,
			        $msg=fmt("CODESYS device %s has no active user management (login answered %s)",
			                 device, results[result]),
			        $sub=login_results[result],
			        $identifier=cat(device), $suppress_for=1 day]);

		if ( result == 0 )
			{
			local ltype = tag_u(find_tag(req$tags, 0x22, 0, F));
			if ( has_tag(req$tags, 0x22, 0, F) && ltype < 2 )
				NOTICE([$note=Weak_Authentication, $conn=c, $src=client, $dst=device,
				        $msg=fmt("CODESYS %s login to %s succeeded: password recoverable from the wire",
				                 login_types[ltype], device),
				        $sub=info?$detail ? info$detail : "",
				        $identifier=cat(client, device, ltype)]);

			fwd_login_ok(c, client, device, info?$detail ? info$detail : "");
			}
		else if ( result != 0x46 && result != 0x47 && is_login_submit(req) )
			fwd_login_failed(c, client, device, info?$detail ? info$detail : "");
		}

	# --- Service probing ---
	if ( has_reply && (result == ERR_L7_UNKNOWNCMDGROUP || result == ERR_L7_UNKNOWNCMD) )
		fwd_unknown_command(c, client, device);

	# --- Unauthorized engineering host ---
	if ( ((g == 1 && cmd == 2) || [g, cmd] in changes) && ! engineering_host_ok(client) )
		NOTICE([$note=Unauthorized_Engineering_Host, $conn=c, $src=client, $dst=device,
		        $msg=fmt("%s from %s, which is not an engineering host", svc_name(info), client),
		        $identifier=cat(client, device), $suppress_for=1 hr]);

	if ( [g, cmd] !in changes || pending || (has_reply && result != 0) )
		return;

	# --- Changes without an authenticated user ---
	if ( ! info?$user && info$auth_known && has_reply )
		{
		if ( [g, cmd] in user_add_commands )
			NOTICE([$note=UserAdded, $conn=c, $src=client, $dst=device,
			        $msg=fmt("CODESYS user created on %s by a session with no authenticated user", device),
			        $sub=info?$detail ? info$detail : "",
			        $identifier=cat(client, device, info?$detail ? info$detail : "")]);
		else
			NOTICE([$note=Unauthenticated_Control, $conn=c, $src=client, $dst=device,
			        $msg=fmt("CODESYS %s accepted on %s without an authenticated user", svc_name(info), device),
			        $sub=info?$detail ? info$detail : "",
			        $identifier=cat(client, device, g, cmd), $suppress_for=1 hr]);
		return;
		}

	# --- Change tracking (opt-in; critical_changes always) ---
	if ( notice_changes || [g, cmd] in critical_changes )
		NOTICE([$note=changes[g, cmd], $conn=c, $src=client, $dst=device,
		        $msg=fmt("CODESYS %s on %s by %s%s", svc_name(info), device, who,
		                 has_reply ? "" : " (no reply seen)"),
		        $sub=info?$detail ? info$detail : "",
		        $identifier=cat(client, device, g, cmd, info?$detail ? info$detail : "")]);
	}

event CODESYS::channel_done(c: connection, ch: ChannelInfo)
	{
	if ( ch?$open_reason && ch$open_reason != 0 && ch$transport == "gateway" )
		{
		NOTICE([$note=Gateway_Channel_Refused, $conn=c,
		        $msg=fmt("CODESYS gateway %s refused a channel from %s to node %s (status 0x%04x)",
		                 conn_device(c), conn_client(c), ch?$target_node ? ch$target_node : "?", ch$open_reason),
		        $identifier=cat(conn_client(c), conn_device(c), ch?$target_node ? ch$target_node : "")]);
		return;
		}

	if ( ch?$open_reason && ch$open_reason != 0 )
		{
		NOTICE([$note=Channel_Rejected, $conn=c,
		        $msg=fmt("CODESYS runtime %s rejected a channel from %s (reason %d): channel pool exhausted?",
		                 conn_device(c), conn_client(c), ch$open_reason),
		        $identifier=cat(conn_client(c), conn_device(c))]);
		return;
		}

	if ( ch?$channel_id && ch$requests == 0 && ch$secure_blobs == 0 )
		NOTICE([$note=Channel_Open, $conn=c,
		        $msg=fmt("%s opened a CODESYS channel on %s and used no service (closed by %s)",
		                 conn_client(c), conn_device(c), ch?$closed_by ? ch$closed_by : "?"),
		        $identifier=cat(conn_client(c), conn_device(c))]);
	}

event CODESYS::gateway_channel_requested(c: connection, node: string)
	{
	fwd_gateway_channel(conn_client(c), conn_device(c));
	}

event CODESYS::connection_summary(c: connection, s: ConnSummary)
	{
	if ( s$gateway_resolves > 0 && s$channels_opened == 0 && conn_client(c) !in engineering_hosts )
		fwd_gateway_scan(c);

	if ( s$identity_queries > 0 && ! s$session_created && s$login_attempts == 0
	     && (s$transport != "udp" || recon_on_udp) )
		NOTICE([$note=Recon_TargetIdent, $conn=c,
		       $msg=fmt("%s made CODESYS device %s identify itself without opening a session",
		                conn_client(c), conn_device(c)),
		       $identifier=cat(conn_client(c), conn_device(c))]);
	}

event codesys::name_service_request(c: connection, is_orig: bool, h: Header, cookie: count)
	{
	fwd_name_query(is_orig ? c$id$orig_h : c$id$resp_h, is_orig ? c$id$resp_h : c$id$orig_h);
	}

event CODESYS::anomaly_found(c: connection, is_orig: bool, what: string)
	{
	if ( what in ignored_anomalies )
		return;
	NOTICE([$note=Protocol_Anomaly, $conn=c,
	        $msg=fmt("CODESYS protocol anomaly from %s: %s", is_orig ? c$id$orig_h : c$id$resp_h, what),
	        $sub=what, $identifier=cat(c$uid, what)]);
	}

event codesys::anomaly(c: connection, is_orig: bool, anomalies: vector of string)
	{
	for ( _, a in anomalies )
		event CODESYS::anomaly_found(c, is_orig, a);
	}

global codesys_analyzers: set[AllAnalyzers::Tag] = {
	Analyzer::ANALYZER_CODESYS_TCP, Analyzer::ANALYZER_CODESYS_SE,
	Analyzer::ANALYZER_CODESYS_UDP, Analyzer::ANALYZER_CODESYS_GATEWAY,
};

# Framing errors (bad block-driver magic, impossible lengths) stop the
# analyzer; before protocol confirmation Zeek does not log them, so surface
# them here: non-CODESYS or broken traffic to a PLC port is itself notable.
global confirmed: set[string] &create_expire=1 day;

event analyzer_confirmation_info(atype: AllAnalyzers::Tag, info: AnalyzerConfirmationInfo)
	{
	if ( atype in codesys_analyzers && info?$c )
		add confirmed[info$c$uid];
	}

event connection_state_remove(c: connection)
	{
	if ( c$uid in confirmed )
		delete confirmed[c$uid];
	}

event analyzer_violation_info(atype: AllAnalyzers::Tag, info: AnalyzerViolationInfo)
	{
	if ( atype !in codesys_analyzers || ! info?$c )
		return;
	local c = info$c;
	local p = c$id$resp_p;
	# A content signature can start the analyzer on unrelated traffic that
	# merely looks like CODESYS; only report framing errors on CODESYS ports
	# or on connections already confirmed as CODESYS.
	if ( c$uid !in confirmed && p !in ports_tcp && p !in ports_se && p !in ports_udp && p !in ports_gateway )
		return;
	NOTICE([$note=Protocol_Anomaly, $conn=c,
	        $msg=fmt("CODESYS framing error on %s:%s from %s: %s",
	                 c$id$resp_h, c$id$resp_p, c$id$orig_h, info$reason),
	        $sub="framing_error", $identifier=cat(c$uid, "framing_error")]);
	}

# --- Out-of-order channel data blocks (CVE-2026-127148) ---------------------

global ooo_reported: set[string, string] &create_expire=1 hr;

event codesys::block_out_of_order(c: connection, is_orig: bool, token: string, block: count, expected: count, outstanding: count)
	{
	if ( outstanding < ooo_block_threshold || [c$uid, token] in ooo_reported )
		return;
	add ooo_reported[c$uid, token];
	local src = is_orig ? c$id$orig_h : c$id$resp_h;
	local dst = is_orig ? c$id$resp_h : c$id$orig_h;
	NOTICE([$note=Out_Of_Order_Block, $conn=c,
	        $msg=fmt("%s sent CODESYS data block %d to %s while %d lower blocks (from %d) were missing: CVE-2026-127148 out-of-order block store",
	                 src, block, dst, outstanding, expected),
	        $sub=fmt("channel %s", bytestring_to_hexstr(token)),
	        $identifier=cat(src, dst)]);
	}

# ---------------------------------------------------------------------------
# Correlation state and notices: standalone node or cluster manager only.
# ---------------------------------------------------------------------------

@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::MANAGER )

global login_failures: table[addr, addr] of count &default=0 &create_expire=guessing_interval;
global guessing_reported: set[addr, addr] &create_expire=guessing_interval;
global unknown_cmds: table[addr, addr] of count &default=0 &create_expire=enumeration_interval;
global ns_targets: table[addr] of set[addr] &create_expire=sweep_interval;
global sweep_reported: set[addr] &create_expire=sweep_interval;

type LoginOk: record {
	w: Where;
	ts: time;
	detail: string;
};

# Last successful login per pair. A success resets the failure count only
# once login_race_window has passed: logins in parallel connections (and,
# in a cluster, observations from different workers) arrive in no fixed
# order, so a success may be seen just before the failures it followed.
global last_ok: table[addr, addr] of LoginOk &create_expire=guessing_interval;

function guessing_success(client: addr, device: addr, ok: LoginOk, n: count)
	{
	NOTICE([$note=Password_Guessing_Success, $uid=ok$w$uid, $id=ok$w$id, $src=client, $dst=device,
	        $msg=fmt("CODESYS login from %s to %s succeeded after %d failures", client, device, n),
	        $sub=ok$detail, $identifier=cat(client, device)]);
	}

event obs_login_failed(w: Where, client: addr, device: addr, detail: string)
	{
	if ( [client, device] in last_ok && network_time() - last_ok[client, device]$ts > login_race_window )
		{
		delete last_ok[client, device];
		delete login_failures[client, device];
		}
	local n = ++login_failures[client, device];
	if ( n < guessing_threshold || [client, device] in guessing_reported )
		return;
	add guessing_reported[client, device];
	NOTICE([$note=Password_Guessing, $uid=w$uid, $id=w$id, $src=client, $dst=device,
	        $msg=fmt("%d failed CODESYS logins from %s to %s within %s", n, client, device, guessing_interval),
	        $sub=detail, $identifier=cat(client, device)]);
	if ( [client, device] in last_ok )
		guessing_success(client, device, last_ok[client, device], n);
	}

event obs_login_ok(w: Where, client: addr, device: addr, detail: string)
	{
	local ok = LoginOk($w=w, $ts=network_time(), $detail=detail);
	if ( login_failures[client, device] >= guessing_threshold )
		guessing_success(client, device, ok, login_failures[client, device]);
	last_ok[client, device] = ok;
	}

event obs_unknown_command(w: Where, client: addr, device: addr)
	{
	if ( ++unknown_cmds[client, device] == enumeration_threshold )
		NOTICE([$note=Service_Enumeration, $uid=w$uid, $id=w$id, $src=client, $dst=device,
		        $msg=fmt("%s probed CODESYS services on %s: %d unknown group/command replies",
		                 client, device, enumeration_threshold),
		        $identifier=cat(client, device)]);
	}

event obs_name_query(src: addr, dst: addr)
	{
	if ( src !in ns_targets )
		ns_targets[src] = set();
	add ns_targets[src][dst];
	if ( |ns_targets[src]| >= sweep_threshold && src !in sweep_reported )
		{
		add sweep_reported[src];
		NOTICE([$note=Discovery_Sweep, $src=src,
		        $msg=fmt("%s sent CODESYS name-service queries to %d devices within %s",
		                 src, |ns_targets[src]|, sweep_interval),
		        $identifier=cat(src)]);
		}
	}

# Gateway scans (RESOLVE without a channel): wait gateway_scan_window for the
# client to open a channel through that gateway (the IDE scans on its own
# connection, then connects on another).

function gateway_scan_notice(w: Where)
	{
	NOTICE([$note=Recon_GatewayResolve, $uid=w$uid, $id=w$id, $src=w$id$orig_h, $dst=w$id$resp_h,
	        $msg=fmt("%s used CODESYS gateway %s to scan for runtimes and opened no channel within %s",
	                 w$id$orig_h, w$id$resp_h, gateway_scan_window),
	        $identifier=cat(w$id$orig_h, w$id$resp_h)]);
	}

function gateway_scan_expired(t: table[addr, addr] of Where, src: addr, gw: addr): interval
	{
	gateway_scan_notice(t[src, gw]);
	return 0 sec;
	}

global gateway_channel_seen: set[addr, addr] &create_expire=gateway_scan_window;
global gateway_scans: table[addr, addr] of Where
	&create_expire=gateway_scan_window &expire_func=gateway_scan_expired;

event obs_gateway_scan(w: Where)
	{
	local k1 = w$id$orig_h;
	local k2 = w$id$resp_h;
	if ( [k1, k2] in gateway_channel_seen || [k1, k2] in gateway_scans )
		return;
	gateway_scans[k1, k2] = w;
	}

event obs_gateway_channel(client: addr, gw: addr)
	{
	add gateway_channel_seen[client, gw];
	if ( [client, gw] in gateway_scans )
		delete gateway_scans[client, gw];
	}

event zeek_done()
	{
	# End of input: scans still waiting for a channel never got one.
	for ( [src, gw], w in gateway_scans )
		gateway_scan_notice(w);
	}

@endif
