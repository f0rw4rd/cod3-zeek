##! Feeds CODESYS runtimes and engineering tools into the software framework
##! (software.log), so asset inventories and version-based vulnerability
##! checks see them next to everything else:
##!
##! * CODESYS::RUNTIME: the device / node behind codesys_device.log entries,
##!   with its product version, plus its runtime core version (CmpRuntime)
##!   as "<device> (runtime core)" when the two differ (e.g. Linux SL
##!   4.21.0.0 on core 3.5.22.20).
##! * CODESYS::ENGINEERING_TOOL: the client application named in
##!   Device.SessionCreate, e.g. "CODESYS V3.5 SP22 Patch 2" -> 3.5.22.2.

@load base/frameworks/software
@load ./main

module CODESYS;

export {
	redef enum Software::Type += {
		## A CODESYS runtime (PLC, soft PLC, HMI target).
		RUNTIME,
		## A CODESYS engineering client (IDE or other SessionCreate caller).
		ENGINEERING_TOOL,
	};
}

## "3.5.22.20" -> Version.
function dotted_version(v: string): Software::Version
	{
	local p = split_string(v, /\./);
	local r: Software::Version;
	if ( |p| > 0 && p[0] == /^[0-9]+$/ )
		r$major = to_count(p[0]);
	if ( |p| > 1 && p[1] == /^[0-9]+$/ )
		r$minor = to_count(p[1]);
	if ( |p| > 2 && p[2] == /^[0-9]+$/ )
		r$minor2 = to_count(p[2]);
	if ( |p| > 3 && p[3] == /^[0-9]+$/ )
		r$minor3 = to_count(p[3]);
	return r;
	}

## "CODESYS V3.5 SP22 Patch 2" -> 3.5.22.2 (service pack and patch as the
## third and fourth parts, as CODESYS numbers its releases).
function ide_version(v: string): Software::Version
	{
	local r: Software::Version;
	local m = find_all_ordered(v, /[0-9]+/);
	local mm = match_pattern(v, /V[0-9]+\.[0-9]+/);
	if ( ! mm$matched || |m| < 2 )
		return r;
	r$major = to_count(m[0]);
	r$minor = to_count(m[1]);
	local sp = find_last(v, /SP[0-9]+/);
	if ( sp != "" )
		r$minor2 = to_count(sp[2:]);
	local patch = find_last(v, /Patch ?[0-9]+/);
	if ( patch != "" )
		r$minor3 = to_count(find_last(patch, /[0-9]+/));
	return r;
	}

function runtime_found(c: connection, dev: DeviceInfo, name: string, v: string)
	{
	if ( dev?$node_address )
		name = fmt("%s [node %s]", name, dev$node_address);
	Software::found(c$id, Software::Info($host=dev$host, $software_type=RUNTIME, $name=name,
	                                     $version=dotted_version(v), $unparsed_version=fmt("%s %s", name, v)));
	}

event CODESYS::device_seen(c: connection, dev: DeviceInfo)
	{
	local name = dev?$device_name && dev$device_name != "" ? dev$device_name : "CODESYS runtime";
	# Product version (name service / GetTargetIdent tag 1): what vendor
	# advisories for packaged runtimes (e.g. Linux SL 4.x) refer to.
	if ( dev?$target_version && dev$target_version != "" )
		runtime_found(c, dev, name, dev$target_version);
	# Runtime core version (CmpRuntime, 3.5.x): what CODESYS advisories
	# for the runtime system refer to. Equal to the above on Control Win.
	if ( dev?$runtime_version && dev$runtime_version != ""
	     && (! dev?$target_version || dev$target_version != dev$runtime_version) )
		runtime_found(c, dev, name + " (runtime core)", dev$runtime_version);
	}

event CODESYS::channel_done(c: connection, ch: ChannelInfo)
	{
	if ( ! ch?$client_version || ch$client_version == "" )
		return;
	local name = ch?$client_app && ch$client_app != "" ? ch$client_app : "CODESYS client";
	local ver = ide_version(ch$client_version);
	local info = Software::Info($host=conn_client(c), $software_type=ENGINEERING_TOOL, $name=name,
	                            $unparsed_version=ch$client_version);
	if ( ver?$major )
		info$version = ver;
	Software::found(c$id, info);
	}
