##! CODESYS V3 protocol logging.
##!
##! codesys.log          one row per service transaction (request + reply)
##! codesys_channel.log  one row per channel (open .. close / connection end)
##! codesys_device.log   runtime identities (name service, GetTargetIdent)

@load base/frameworks/notice
@load ./consts
@load-sigs ./dpd.sig

module CODESYS;

export {
	redef enum Log::ID += { LOG, CHANNEL_LOG, DEVICE_LOG };

	global log_policy: Log::PolicyHook;
	global log_policy_channel: Log::PolicyHook;
	global log_policy_device: Log::PolicyHook;

	## Ports per transport. Change with redef before zeek_init.
	const ports_tcp: set[port] = { 11740/tcp, 11741/tcp, 11742/tcp, 11743/tcp } &redef;
	const ports_se: set[port] = { 1105/tcp } &redef;
	const ports_udp: set[port] = { 1740/udp, 1741/udp, 1742/udp, 1743/udp } &redef;
	const ports_gateway: set[port] = { 1217/tcp } &redef;

	## Unanswered requests kept per connection before the oldest is flushed.
	const max_pending: count = 256 &redef;

	## Cyclic read-only polling an online IDE or HMI repeats several times
	## a second (status, operating mode, monitoring and visualisation
	## updates). Successful polls are counted per channel (`polls` in
	## codesys_channel.log) instead of one codesys.log row each; failed
	## ones are still logged, and detections see every transaction.
	option polling_commands: set[count, count] = {
		[1, 7],     # Device.GET_OPERATING_MODE
		[2, 20],    # App.READ_STATUS
		[3, 1],     # Monitoring.READ_LIST_ONCE
		[4, 3],     # Visualization.POLL
		[4, 4],     # Visualization.DATA_EXCHANGE
		[27, 1],    # Monitoring2.READ
	};

	## Log every polling transaction to codesys.log as well.
	option log_polling = F;

	## Channels tracked per connection. Data on further channel tokens is
	## counted under one overflow channel ("*") and raises an anomaly.
	const max_channels: count = 64 &redef;

	## codesys.log
	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		## tcp, se (Schneider 1105), udp, gateway
		transport: string &log;
		## Engineering client and device (runtime or gateway) of the
		## transaction. On UDP these need not match orig/resp: the runtime
		## may have sent the flow's first packet.
		client: addr &log &optional;
		device: addr &log &optional;
		## Channel token (chanid ++ cookie), or gateway channel id.
		channel: string &log &optional;
		## Gateway only: node address of the runtime the channel leads to.
		target_node: string &log &optional;
		## Device session handle from the service header.
		session: string &log &optional;
		## User logged in on this session, if seen.
		user: string &log &optional;
		## Service group / command names and raw ids.
		service: string &log;
		command: string &log;
		group_id: count &log;
		command_id: count &log;
		## L7 payload sizes.
		request_len: count &log &optional;
		reply_len: count &log &optional;
		## Result code from the reply and its name.
		result: count &log &optional;
		result_name: string &log &optional;
		## Service-specific detail: user, file, app, shell command, ...
		detail: string &log &optional;
		## Request or reply spanned several channel frames.
		reassembled: bool &log &default=F;
		## Request was seen but no reply (connection ended first).
		no_reply: bool &log &default=F;
		## Whether the session's login state is known: its login, or the
		## opening of its channel, was seen. False when the capture (or
		## Zeek) started inside an established session, so a missing
		## `user` does not mean unauthenticated.
		auth_known: bool &log &default=F;
	};

	## codesys_channel.log
	type ChannelInfo: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		transport: string &log;
		channel: string &log &optional;
		## Gateway only: node address of the runtime the channel leads to.
		target_node: string &log &optional;
		channel_id: count &log &optional;
		version: count &log &optional;
		client_buffer: count &log &optional;
		server_buffer: count &log &optional;
		## Channel-open reply reason (0 = accepted).
		open_reason: count &log &optional;
		## Close reason and who closed (client / server / conn_end).
		close_reason: count &log &optional;
		closed_by: string &log &optional;
		## Client identity from Device.SessionCreate.
		client_app: string &log &optional;
		client_vendor: string &log &optional;
		client_version: string &log &optional;
		client_host: string &log &optional;
		## Users that logged in successfully / login attempts that failed.
		users: set[string] &log &optional;
		logins_ok: count &log &default=0;
		logins_failed: count &log &default=0;
		## Service requests carried / CmpSecureChannel (TLS) blobs.
		requests: count &log &default=0;
		secure_blobs: count &log &default=0;
		## Successful polling transactions not logged one by one
		## (see polling_commands).
		polls: count &log &default=0;
		## Most client data blocks still missing when a later block arrived
		## (0 / unset for in-order traffic; see Out_Of_Order_Block).
		max_blocks_outstanding: count &log &optional;
	};

	## codesys_device.log
	type DeviceInfo: record {
		ts: time &log;
		uid: string &log;
		host: addr &log;
		## name_service, target_ident or gateway_resolve
		source: string &log;
		## CODESYS node address (gateway_resolve). `host` is then the
		## gateway that reported the node, not the node itself.
		node_address: string &log &optional;
		node_name: string &log &optional;
		device_name: string &log &optional;
		vendor: string &log &optional;
		serial: string &log &optional;
		## Runtime (CmpRuntime) version, GetTargetIdent tag 6.
		runtime_version: string &log &optional;
		## Target / product version (name service, GetTargetIdent tag 1).
		target_version: string &log &optional;
		target_type: count &log &optional;
		target_id: string &log &optional;
	};

	## A completed (or abandoned) service transaction. Detection scripts
	## hook this rather than the raw analyzer events.
	global transaction: event(c: connection, info: Info, req: Service, rep: Service, has_reply: bool);

	## Raised once per finished channel.
	global channel_done: event(c: connection, ch: ChannelInfo);

	## Raised once per runtime identity seen.
	global device_seen: event(c: connection, dev: DeviceInfo);

	## A gateway opened a channel for a client (to node address `node`).
	global gateway_channel_requested: event(c: connection, node: string);

	## Raised at connection end with per-connection facts.
	type ConnSummary: record {
		transport: string;
		channels_opened: count &default=0;
		requests: count &default=0;
		session_created: bool &default=F;
		identity_queries: count &default=0;
		login_attempts: count &default=0;
		logins_ok: count &default=0;
		## Gateway: RESOLVE (network scan) requests answered.
		gateway_resolves: count &default=0;
	};
	global connection_summary: event(c: connection, s: ConnSummary);

	# --- Tag helpers (shared with detect.zeek) ---

	## First tag with `id` (optionally under parent `parent`), anywhere in the tree.
	global find_tag: function(tags: vector of Tag, id: count, parent: count &default=0, any_parent: bool &default=T): Tag;
	global has_tag: function(tags: vector of Tag, id: count, parent: count &default=0, any_parent: bool &default=T): bool;
	global tag_u: function(t: Tag): count;
	global tag_str: function(t: Tag): string;
	global result_of: function(s: Service): count;
	global has_result: function(s: Service): bool;

	## A protocol inconsistency found by the scripts (e.g. a frame whose
	## claimed direction does not match its sender). detect.zeek reports
	## these like the analyzer's anomalies.
	global anomaly_found: event(c: connection, is_orig: bool, what: string);

	## Engineering client / device of a CODESYS connection (on UDP the
	## runtime may be the originator).
	global conn_client: function(c: connection): addr;
	global conn_device: function(c: connection): addr;

	## NODEADDRESS (u16 LE word count + words) -> "0308.1000.2ddc.7f00.0001",
	## each word as its two wire bytes (the IDE's notation).
	global node_address_str: function(a: string): string;
}

redef record connection += {
	codesys_state: any &optional;
};

type Pending: record {
	info: Info;
	req: Service;
};

type State: record {
	transport: string;
	pending: table[string] of vector of Pending;
	n_pending: count &default=0;
	channels: table[string] of ChannelInfo;
	## session handle -> user name submitted / logged in
	login_user: table[count] of string;
	session_user: table[count] of string;
	## last application logged into on a channel (App.Login)
	app_name: table[string] of string;
	## gateway channel key -> target node address
	gw_target: table[string] of string;
	## Whether the engineering client is the connection originator. Set
	## for TCP at once; for UDP by the first channel-open request or
	## client frame. Frames claiming the other direction are dropped.
	client_is_orig: bool &optional;
	## Channel keys whose opening was seen (survives a close).
	opened: set[string];
	## Channel keys already reported as used without being opened.
	unopened: set[string];
	summary: ConnSummary;
};

const EMPTY_TAG: Tag = [$parent=0, $depth=0, $id=0, $size=0, $data=""];
const ERROR_TAG = 0xff7f;
const LOGIN_RESULT_PARENT = 0xff82;

redef likely_server_ports += { 11740/tcp, 11741/tcp, 11742/tcp, 11743/tcp, 1105/tcp, 1217/tcp,
                               1740/udp, 1741/udp, 1742/udp, 1743/udp };

event zeek_init() &priority=5
	{
	Log::create_stream(CODESYS::LOG, [$columns=Info, $path="codesys", $policy=log_policy]);
	Log::create_stream(CODESYS::CHANNEL_LOG, [$columns=ChannelInfo, $path="codesys_channel", $policy=log_policy_channel]);
	Log::create_stream(CODESYS::DEVICE_LOG, [$columns=DeviceInfo, $path="codesys_device", $policy=log_policy_device]);

	Analyzer::register_for_ports(Analyzer::ANALYZER_CODESYS_TCP, ports_tcp);
	Analyzer::register_for_ports(Analyzer::ANALYZER_CODESYS_SE, ports_se);
	Analyzer::register_for_ports(Analyzer::ANALYZER_CODESYS_UDP, ports_udp);
	Analyzer::register_for_ports(Analyzer::ANALYZER_CODESYS_GATEWAY, ports_gateway);
	}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function find_tag(tags: vector of Tag, id: count, parent: count, any_parent: bool): Tag
	{
	for ( i in tags )
		{
		if ( tags[i]$id == id && (any_parent || tags[i]$parent == parent) )
			return tags[i];
		}
	return EMPTY_TAG;
	}

function has_tag(tags: vector of Tag, id: count, parent: count, any_parent: bool): bool
	{
	for ( i in tags )
		{
		if ( tags[i]$id == id && (any_parent || tags[i]$parent == parent) )
			return T;
		}
	return F;
	}

## Little-endian integer value of a 1/2/4/8-byte leaf (first 4 bytes otherwise).
function tag_u(t: Tag): count
	{
	local n = |t$data|;
	if ( n == 0 )
		return 0;
	if ( n == 1 || n == 2 || n == 4 || n == 8 )
		return bytestring_to_count(t$data, T);
	if ( n > 4 )
		return bytestring_to_count(t$data[0:4], T);
	return bytestring_to_count(t$data[0:2], T);
	}

## Printable string from a leaf: ASCII/UTF-8 up to the first NUL, or UTF-16LE
## (optionally behind a u32 length prefix) folded to its ASCII range.
function tag_str(t: Tag): string
	{
	local d = t$data;
	if ( |d| == 0 )
		return "";

	# u32 byte-length prefix + UTF-16LE (GetTargetIdent strings).
	if ( |d| >= 6 && bytestring_to_count(d[0:4], T) + 4 <= |d| && d[5] == "\x00" )
		d = d[4:];

	if ( |d| >= 2 && d[1] == "\x00" && d[0] != "\x00" )
		d = gsub(d, /\x00/, "");
	else
		d = split_string1(d, /\x00/)[0];

	return to_string_literal(d);
	}

function has_result(s: Service): bool
	{
	if ( has_tag(s$tags, ERROR_TAG) )
		return T;
	if ( has_tag(s$tags, 0x20, LOGIN_RESULT_PARENT, F) )
		return T;
	return F;
	}

## Result code of a reply: the 0xFF7F error tag, else the device-login result
## (parent 0xFF82, leaf 0x20). 0 when neither is present.
function result_of(s: Service): count
	{
	local t = find_tag(s$tags, ERROR_TAG);
	if ( t$id == ERROR_TAG )
		return tag_u(t);
	t = find_tag(s$tags, 0x20, LOGIN_RESULT_PARENT, F);
	if ( t$id == 0x20 )
		return tag_u(t);
	return 0;
	}

## Device.Login request that submits credentials: asymmetric round 2
## (mode tag 0x25 = 2), or a symmetric/plain login carrying the 0x81
## credential parent (XOR round 2 has no mode tag).
function is_login_submit(req: Service): bool
	{
	# Top-level tags only: a decoy nested elsewhere must not count. A
	# request whose tags were truncated may hide its round; count it.
	if ( req$tags_truncated )
		return T;
	if ( has_tag(req$tags, 0x25, 0, F) )
		return tag_u(find_tag(req$tags, 0x25, 0, F)) == 2;
	return has_tag(req$tags, 0x81, 0, F);
	}

function get_state(c: connection): State
	{
	if ( c?$codesys_state )
		return c$codesys_state as State;

	local transport = "tcp";
	if ( c$id$resp_p in ports_udp || c$id$orig_p in ports_udp || get_port_transport_proto(c$id$resp_p) == udp )
		transport = "udp";
	else if ( c$id$resp_p in ports_gateway )
		transport = "gateway";
	else if ( c$id$resp_p in ports_se )
		transport = "se";

	local st = State($transport=transport, $pending=table(), $channels=table(), $login_user=table(),
	                 $session_user=table(), $app_name=table(), $gw_target=table(), $opened=set(), $unopened=set(), $summary=ConnSummary($transport=transport));
	# TCP: the originator is the client (CODESYS ports are in
	# likely_server_ports, so mid-stream flows are oriented the same way).
	if ( transport != "udp" )
		st$client_is_orig = T;
	c$codesys_state = st;
	return st;
	}

function anomaly(c: connection, is_orig: bool, what: string)
	{
	event CODESYS::anomaly_found(c, is_orig, what);
	}

## Checks that a message's claimed direction (channel flag, service id or
## gateway magic, all attacker-controlled) matches the side that sent it.
## On UDP the first channel message fixes which side is the client.
function direction_ok(c: connection, st: State, is_orig: bool, claims_client: bool, what: string): bool
	{
	if ( ! st?$client_is_orig )
		st$client_is_orig = claims_client ? is_orig : ! is_orig;
	if ( (is_orig == st$client_is_orig) == claims_client )
		return T;
	anomaly(c, is_orig, what + "_direction_mismatch");
	return F;
	}

function client_addr(c: connection, st: State): addr
	{
	return (st?$client_is_orig && ! st$client_is_orig) ? c$id$resp_h : c$id$orig_h;
	}

function device_addr(c: connection, st: State): addr
	{
	return (st?$client_is_orig && ! st$client_is_orig) ? c$id$orig_h : c$id$resp_h;
	}

function channel_key(s: Service, st: State): string
	{
	if ( st$transport == "gateway" && s$token == "" )
		return "gw";
	return bytestring_to_hexstr(s$token);
	}

function node_address_str(a: string): string
	{
	if ( |a| < 2 )
		return "";
	local words = bytestring_to_count(a[0:2], T);
	local parts: vector of string = vector();
	local i = 0;
	while ( i < words && 2 + 2 * i + 2 <= |a| )
		{
		parts += fmt("%04x", bytestring_to_count(a[2 + 2 * i:4 + 2 * i], F));
		++i;
		}
	return |parts| == 0 ? "-" : join_string_vec(parts, ".");
	}

function get_channel(c: connection, st: State, key: string): ChannelInfo
	{
	if ( key !in st$channels && |st$channels| >= max_channels )
		{
		if ( "*" !in st$channels )
			{
			anomaly(c, T, "too_many_channels");
			st$channels["*"] = ChannelInfo($ts=network_time(), $uid=c$uid, $id=c$id,
			                               $transport=st$transport, $channel="*");
			}
		return st$channels["*"];
		}
	if ( key !in st$channels && key in st$gw_target )
		st$channels[key] = ChannelInfo($ts=network_time(), $uid=c$uid, $id=c$id, $transport=st$transport,
		                               $channel=key, $target_node=st$gw_target[key]);
	if ( key !in st$channels )
		st$channels[key] = ChannelInfo($ts=network_time(), $uid=c$uid, $id=c$id,
		                               $transport=st$transport, $channel=key);
	return st$channels[key];
	}

function flush_channel(c: connection, st: State, key: string, by: string)
	{
	if ( key !in st$channels )
		return;
	local ch = st$channels[key];
	if ( ! ch?$closed_by )
		ch$closed_by = by;
	Log::write(CODESYS::CHANNEL_LOG, ch);
	event CODESYS::channel_done(c, ch);
	delete st$channels[key];
	if ( key in st$app_name )
		delete st$app_name[key];
	if ( key in st$gw_target )
		delete st$gw_target[key];
	}

## Packed runtime version leaf (u32, bytes reversed) -> "3.5.22.30".
function runtime_version(t: Tag): string
	{
	if ( |t$data| < 4 )
		return "";
	return fmt("%d.%d.%d.%d", bytestring_to_count(t$data[3]), bytestring_to_count(t$data[2]),
	           bytestring_to_count(t$data[1]), bytestring_to_count(t$data[0]));
	}

## Service-specific detail for a request (and its reply).
function detail_of(st: State, key: string, req: Service, rep: Service, has_reply: bool): string
	{
	local g = req$group & 0x7f;
	local cmd = req$command;
	local t: Tag;

	if ( g == 1 && cmd == 2 )   # Device.Login
		{
		local parts: vector of string = vector();
		if ( has_tag(req$tags, 0x22) )
			parts += fmt("type=%s", login_types[tag_u(find_tag(req$tags, 0x22))]);
		if ( has_tag(req$tags, 0x25) )
			parts += fmt("step=%d", tag_u(find_tag(req$tags, 0x25)));
		t = find_tag(req$tags, 0x10, 0x81, F);
		if ( t$id == 0x10 )
			parts += fmt("user=%s", tag_str(t));
		return join_string_vec(parts, " ");
		}

	if ( g == 1 && cmd == 6 )   # SetOperatingMode
		{
		local mode = tag_u(find_tag(req$tags, 0x54));
		local names: table[count] of string = { [0] = "NONE", [1] = "DEBUG", [2] = "LOCKED", [3] = "OPERATIONAL" };
		return fmt("mode=%s", mode in names ? names[mode] : cat(mode));
		}

	if ( g == 1 && cmd == 1 && has_reply )   # GetTargetIdent
		return fmt("device=%s version=%s", tag_str(find_tag(rep$tags, 2, 0, F)),
		           runtime_version(find_tag(rep$tags, 6, 0, F)));

	if ( g == 2 && cmd == 1 )   # App.Login
		{
		t = find_tag(req$tags, 1, 0, F);
		return fmt("app=%s", tag_str(t));
		}

	if ( g == 2 && key in st$app_name )
		return fmt("app=%s", st$app_name[key]);

	if ( g == 17 )   # PLCShell
		return tag_str(find_tag(req$tags, 16));

	if ( g == 8 )   # FileTransfer: name / path in tag 1, 11, 14 or 7{session, name}
		{
		for ( _, id in vector(1, 11, 14) )
			{
			t = find_tag(req$tags, id);
			if ( t$id == id && |t$data| > 0 )
				return fmt("file=%s", tag_str(t));
			}
		t = find_tag(req$tags, 7);
		if ( t$id == 7 && |t$data| > 4 )
			return fmt("file=%s", tag_str([$parent=0, $depth=0, $id=7, $size=t$size, $data=t$data[4:]]));
		return "";
		}

	if ( g == 12 )   # User / rights management: user (0x10) or name (3) tags
		{
		for ( _, id in vector(0x10, 3) )
			{
			t = find_tag(req$tags, id);
			if ( t$id == id && |t$data| > 0 )
				return fmt("name=%s", tag_str(t));
			}
		}

	return "";
	}

function emit(c: connection, st: State, key: string, p: Pending, rep: Service, has_reply: bool)
	{
	local info = p$info;
	local req = p$req;

	if ( has_reply )
		{
		info$reply_len = rep$payload_len;
		if ( rep$reassembled )
			info$reassembled = T;
		if ( has_result(rep) )
			{
			info$result = result_of(rep);
			info$result_name = results[info$result];
			}
		}
	else
		info$no_reply = T;

	local d = detail_of(st, key, req, rep, has_reply);
	if ( |d| > 0 )
		info$detail = d;

	if ( req$session in st$session_user )
		info$user = st$session_user[req$session];
	info$auth_known = info?$user || key in st$opened;

	local poll = has_reply && [info$group_id, info$command_id] in polling_commands
	             && (! info?$result || info$result == 0);
	if ( poll && ! log_polling )
		++get_channel(c, st, key)$polls;
	else
		Log::write(CODESYS::LOG, info);
	event CODESYS::transaction(c, info, req, rep, has_reply);
	}

## Book-keeping for login / session / app state, run on a paired transaction.
function track_session(c: connection, st: State, key: string, req: Service, rep: Service, has_reply: bool)
	{
	local g = req$group & 0x7f;
	local cmd = req$command;
	local ch = get_channel(c, st, key);

	if ( g == 1 && cmd == 10 )   # SessionCreate: client identity (parent 0x83)
		{
		st$summary$session_created = T;
		local ids: table[count] of string = { [0x41] = "app", [0x42] = "vendor", [0x43] = "host", [0x44] = "version" };
		for ( id, what in ids )
			{
			local t = find_tag(req$tags, id, 0x83, F);
			if ( t$id != id )
				next;
			local v = tag_str(t);
			switch ( what )
				{
				case "app": ch$client_app = v; break;
				case "vendor": ch$client_vendor = v; break;
				case "host": ch$client_host = v; break;
				case "version": ch$client_version = v; break;
				}
			}
		}

	if ( g == 1 && cmd == 1 )
		++st$summary$identity_queries;

	if ( g == 1 && cmd == 2 && is_login_submit(req) )   # Device.Login, credential round
		{
		++st$summary$login_attempts;
		local ut = find_tag(req$tags, 0x10, 0x81, F);
		st$login_user[req$session] = ut$id == 0x10 ? tag_str(ut) : "";

		if ( has_reply && has_result(rep) )
			{
			local user = req$session in st$login_user ? st$login_user[req$session] : "";
			if ( result_of(rep) == 0 )
				{
				++ch$logins_ok;
				++st$summary$logins_ok;
				if ( ! ch?$users )
					ch$users = set();
				add ch$users[user];
				st$session_user[req$session] = user;
				}
			else
				++ch$logins_failed;
			}
		}

	if ( g == 1 && cmd == 3 && req$session in st$session_user )   # Device.Logout
		delete st$session_user[req$session];

	if ( g == 2 && cmd == 1 )   # App.Login
		st$app_name[key] = tag_str(find_tag(req$tags, 1, 0, F));
	}

# ---------------------------------------------------------------------------
# Analyzer events
# ---------------------------------------------------------------------------

## Removes entry `i` from the queue `pkey`, dropping the queue when empty.
function take_pending(st: State, pkey: string, i: count): Pending
	{
	local q = st$pending[pkey];
	local p = q[i];
	local rest: vector of Pending = vector();
	for ( j in q )
		if ( j != i )
			rest += q[j];
	if ( |rest| == 0 )
		delete st$pending[pkey];
	else
		st$pending[pkey] = rest;
	--st$n_pending;
	return p;
	}

## The request a reply answers. A channel reply acknowledges the last block
## of its request, so it answers the request with the highest sequence
## number not above its ack (the earliest one on a tie: the runtime drops
## a repeated sequence number). Requests the runtime dropped (stale or
## replayed numbers) stay queued and end up as no_reply. Gateway replies
## carry the request handle in seq.
function match_reply(st: State, pkey: string, rep: Service): int
	{
	local q = st$pending[pkey];
	local best = -1;
	for ( i in q )
		{
		local rs = q[i]$req$seq;
		if ( st$transport == "gateway" )
			{
			if ( rs == rep$seq )
				return i;
			next;
			}
		if ( rs <= rep$ack && (best < 0 || rs > q[best]$req$seq) )
			best = i;
		}
	return best;
	}

event codesys::service(c: connection, is_orig: bool, h: Header, s: Service)
	{
	local st = get_state(c);
	if ( ! direction_ok(c, st, is_orig, s$from_client, "service") )
		return;

	local key = channel_key(s, st);
	local g = s$group & 0x7f;
	local pkey = fmt("%s|%d|%d", key, g, s$command);

	if ( s$from_client )
		{
		# The runtime silently drops a message whose CRC does not match;
		# it is reported as an anomaly by the analyzer, not as a request.
		if ( ! s$crc_ok )
			return;

		# On a TCP connection seen from its handshake every channel open is
		# visible: data on any other channel was injected or belongs to
		# someone else's channel.
		if ( st$transport != "udp" && key != "gw" && key !in st$opened && key !in st$unopened
		     && c?$history && /^[Ss]/ in c$history )
			{
			add st$unopened[key];
			anomaly(c, is_orig, "channel_not_opened");
			}

		local ch = get_channel(c, st, key);
		++ch$requests;
		++st$summary$requests;

		local info = Info($ts=network_time(), $uid=c$uid, $id=c$id, $transport=st$transport,
		                  $client=client_addr(c, st), $device=device_addr(c, st),
		                  $service=groups[g], $command=commands[g, s$command],
		                  $group_id=g, $command_id=s$command,
		                  $request_len=s$payload_len, $reassembled=s$reassembled);
		if ( key != "gw" )
			info$channel = key;
		if ( key in st$gw_target )
			info$target_node = st$gw_target[key];
		if ( s$session != 0 )
			info$session = fmt("0x%08x", s$session);
		if ( s$tags_truncated && g == 1 )
			anomaly(c, is_orig, "device_request_tags_truncated");

		if ( pkey !in st$pending )
			st$pending[pkey] = vector();
		st$pending[pkey] += Pending($info=info, $req=s);
		++st$n_pending;

		# Bound memory: flush the oldest entry of some queue when too many
		# requests are open.
		if ( st$n_pending > max_pending )
			{
			# Pick a queue first: the table must not change while iterated.
			local victim = "";
			for ( k in st$pending )
				{
				victim = k;
				break;
				}
			if ( victim != "" )
				emit(c, st, split_string1(victim, /\|/)[0], take_pending(st, victim, 0), s, F);
			}
		return;
		}

	if ( pkey !in st$pending )
		return;
	local i = match_reply(st, pkey, s);
	if ( i < 0 )
		return;
	local p = take_pending(st, pkey, int_to_count(i));
	track_session(c, st, key, p$req, s, T);
	emit(c, st, key, p, s, T);
	}

event codesys::secure_service(c: connection, is_orig: bool, h: Header, s: Service)
	{
	local st = get_state(c);
	if ( ! direction_ok(c, st, is_orig, s$from_client, "service") )
		return;
	local ch = get_channel(c, st, channel_key(s, st));
	++ch$secure_blobs;
	if ( s$from_client )
		++st$summary$requests;
	}

event codesys::channel_open_request(c: connection, is_orig: bool, h: Header, version: count, msg_id: count, buffer_size: count)
	{
	local st = get_state(c);
	if ( ! direction_ok(c, st, is_orig, T, "channel_open") )
		return;
	++st$summary$channels_opened;
	# The channel key is only known from the reply; park the request.
	local key = fmt("open-%d", msg_id);
	local ch = get_channel(c, st, key);
	ch$version = version;
	ch$client_buffer = buffer_size;
	}

event codesys::channel_open_reply(c: connection, is_orig: bool, h: Header, version: count, msg_id: count, reason: count, chan_id: count, buffer_size: count, token: string)
	{
	local st = get_state(c);
	if ( ! direction_ok(c, st, is_orig, F, "channel_open_reply") )
		return;
	local okey = fmt("open-%d", msg_id);
	local ch: ChannelInfo;
	if ( okey in st$channels )
		{
		ch = st$channels[okey];
		delete st$channels[okey];
		}
	else
		ch = ChannelInfo($ts=network_time(), $uid=c$uid, $id=c$id, $transport=st$transport);

	ch$open_reason = reason;
	ch$server_buffer = buffer_size;
	if ( reason != 0 )
		{
		ch$closed_by = "rejected";
		Log::write(CODESYS::CHANNEL_LOG, ch);
		event CODESYS::channel_done(c, ch);
		return;
		}

	ch$channel_id = chan_id;
	local key = bytestring_to_hexstr(token);
	ch$channel = key;
	st$channels[key] = ch;
	add st$opened[key];
	}

event codesys::channel_close(c: connection, is_orig: bool, h: Header, from_client: bool, chan_id: count, reason: count, token: string)
	{
	local st = get_state(c);
	if ( ! direction_ok(c, st, is_orig, from_client, "channel_close") )
		return;
	local key = bytestring_to_hexstr(token);
	if ( key !in st$channels )
		return;
	st$channels[key]$close_reason = reason;
	flush_channel(c, st, key, from_client ? "client" : "server");
	}

event codesys::name_service_request(c: connection, is_orig: bool, h: Header, cookie: count)
	{
	++get_state(c)$summary$identity_queries;
	}

global seen_devices: table[addr, string] of bool &create_expire=1day;

function log_device(c: connection, dev: DeviceInfo)
	{
	local k = cat(dev$source, dev?$node_address ? dev$node_address : "", dev?$serial ? dev$serial : "", dev?$runtime_version ? dev$runtime_version : "",
	              dev?$target_version ? dev$target_version : "");
	if ( [dev$host, k] in seen_devices )
		return;
	seen_devices[dev$host, k] = T;
	Log::write(CODESYS::DEVICE_LOG, dev);
	event CODESYS::device_seen(c, dev);
	}

event codesys::name_service_reply(c: connection, is_orig: bool, h: Header, cookie: count, info: NodeInfo)
	{
	# The replying node is the sender of this datagram.
	local host = is_orig ? c$id$orig_h : c$id$resp_h;
	log_device(c, DeviceInfo($ts=network_time(), $uid=c$uid, $host=host, $source="name_service",
	                         $node_name=info$node_name, $device_name=info$device_name,
	                         $vendor=info$vendor_name, $serial=info$serial,
	                         $target_version=info$target_version, $target_type=info$target_type,
	                         $target_id=fmt("0x%08x", info$target_id)));
	}

event CODESYS::transaction(c: connection, info: Info, req: Service, rep: Service, has_reply: bool) &priority=10
	{
	# GetTargetIdent reply -> device inventory.
	if ( ! has_reply || info$group_id != 1 || info$command_id != 1 )
		return;
	local ident = find_tag(rep$tags, 1, 0, F);
	local dev = DeviceInfo($ts=network_time(), $uid=c$uid, $host=info$device, $source="target_ident",
	                       $device_name=tag_str(find_tag(rep$tags, 2, 0, F)),
	                       $vendor=tag_str(find_tag(rep$tags, 3, 0, F)),
	                       $node_name=tag_str(find_tag(rep$tags, 4, 0, F)),
	                       $runtime_version=runtime_version(find_tag(rep$tags, 6, 0, F)));
	if ( info?$target_node )
		dev$node_address = info$target_node;   # behind a gateway: host is the gateway
	local serial = find_tag(rep$tags, 9, 0, F);
	if ( |serial$data| > 2 )
		dev$serial = tag_str([$parent=0, $depth=0, $id=9, $size=serial$size, $data=serial$data[2:]]);
	if ( |ident$data| >= 12 )
		{
		dev$target_type = bytestring_to_count(ident$data[0:4], T);
		dev$target_id = fmt("0x%08x", bytestring_to_count(ident$data[4:8], T));
		dev$target_version = runtime_version([$parent=0, $depth=0, $id=0, $size=4, $data=ident$data[8:12]]);
		}
	log_device(c, dev);
	}

event connection_state_remove(c: connection) &priority=-5
	{
	if ( ! c?$codesys_state )
		return;
	local st = get_state(c);
	local empty: Service = [$token="", $seq=0, $ack=0, $from_client=F, $group=0, $subgroup=0,
	                        $command=0, $session=0, $content_size=0, $payload_len=0, $crc_ok=T,
	                        $reassembled=F, $tags_ok=T, $tags_truncated=F, $tags=vector()];
	for ( k, q in st$pending )
		for ( i in q )
			emit(c, st, split_string1(k, /\|/)[0], q[i], empty, F);
	st$pending = table();

	for ( key in copy(st$channels) )
		flush_channel(c, st, key, "conn_end");

	event CODESYS::connection_summary(c, st$summary);
	}

# ---------------------------------------------------------------------------
# Gateway (TCP 1217) commands
# ---------------------------------------------------------------------------

event codesys::gateway_frame(c: connection, is_orig: bool, from_client: bool, command_class: count, command_op: count, handle: count, reply_type: count, frame_len: count) &priority=5
	{
	# The port decides the transport label; a gateway found by its content
	# signature on another port is relabelled here.
	local st = get_state(c);
	if ( st$transport != "gateway" )
		{
		st$transport = "gateway";
		st$summary$transport = "gateway";
		}
	}

event codesys::gateway_open_channel_request(c: connection, handle: count, node: string)
	{
	}

event codesys::gateway_open_channel_reply(c: connection, handle: count, status: count, node: string, channel: string, comm_buffer: count)
	{
	local st = get_state(c);
	local target = node_address_str(node);
	local key = "";

	if ( status != 0 || |channel| != 4 )
		{
		# Refused (no route, no such node, ...): log the attempt and finish it.
		key = fmt("gw-open-%d", handle);
		st$channels[key] = ChannelInfo($ts=network_time(), $uid=c$uid, $id=c$id, $transport=st$transport,
		                               $open_reason=status);
		if ( target != "" )
			st$channels[key]$target_node = target;
		flush_channel(c, st, key, "server");
		return;
		}

	key = bytestring_to_hexstr(channel);
	++st$summary$channels_opened;
	add st$opened[key];
	event CODESYS::gateway_channel_requested(c, target);
	if ( target != "" )
		st$gw_target[key] = target;
	local ch = get_channel(c, st, key);
	ch$channel_id = bytestring_to_count(channel, T);
	ch$server_buffer = comm_buffer;
	ch$open_reason = 0;
	}

event codesys::gateway_resolve_reply(c: connection, handle: count, status: count, nodes: vector of GatewayNode)
	{
	local st = get_state(c);
	++st$summary$gateway_resolves;
	for ( _, n in nodes )
		log_device(c, DeviceInfo($ts=network_time(), $uid=c$uid, $host=c$id$resp_h, $source="gateway_resolve",
		                         $node_address=node_address_str(n$address),
		                         $node_name=n$node_name, $device_name=n$device_name,
		                         $vendor=n$vendor_name, $serial=n$serial,
		                         $target_version=n$target_version, $target_type=n$target_type,
		                         $target_id=fmt("0x%08x", n$target_id)));
	}

# ---------------------------------------------------------------------------
# Channel data block order
# ---------------------------------------------------------------------------

event codesys::block_out_of_order(c: connection, is_orig: bool, token: string, block: count, expected: count, outstanding: count) &priority=5
	{
	local st = get_state(c);
	local ch = get_channel(c, st, bytestring_to_hexstr(token));
	if ( ! ch?$max_blocks_outstanding || outstanding > ch$max_blocks_outstanding )
		ch$max_blocks_outstanding = outstanding;
	}

function conn_client(c: connection): addr
	{
	return c?$codesys_state ? client_addr(c, c$codesys_state as State) : c$id$orig_h;
	}

function conn_device(c: connection): addr
	{
	return c?$codesys_state ? device_addr(c, c$codesys_state as State) : c$id$resp_h;
	}
