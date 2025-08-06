@load base/protocols/conn/removal-hooks

module PROXY_PROTOCOL_V2;

export {
	## Log stream identifier.
	redef enum Log::ID += { LOG };

	## The ports to register PROXY_PROTOCOL_V2 for.
	const ports = {
		# TODO: Replace with actual port(s).
		12345/tcp,
	} &redef;

	## Record type containing the column fields of the PROXY_PROTOCOL_V2 log.
	type Info: record {
		## Timestamp for when the activity happened.
		ts: time &log;
		## Unique ID for the connection.
		uid: string &log;
		## The connection's 4-tuple of endpoint addresses/ports.
		id: conn_id &log;

		# TODO: Adapt subsequent fields as needed.

		## Request-side payload.
		request: string &optional &log;
		## Response-side payload.
		reply: string &optional &log;
	};

	## A default logging policy hook for the stream.
	global log_policy: Log::PolicyHook;

	## Default hook into PROXY_PROTOCOL_V2 logging.
	global log_proxy_protocol_v2: event(rec: Info);

	## PROXY_PROTOCOL_V2 finalization hook.
	global finalize_proxy_protocol_v2: Conn::RemovalHook;
}

redef record connection += {
	proxy_protocol_v2: Info &optional;
};

redef likely_server_ports += { ports };

# TODO: If you're going to send file data into the file analysis framework, you
# need to provide a file handle function. This is a simple example that's
# sufficient if the protocol only transfers a single, complete file at a time.
#
# function get_file_handle(c: connection, is_orig: bool): string
#	{
#	return cat(Analyzer::ANALYZER_PROXY_PROTOCOL_V2, c$start_time, c$id, is_orig);
#	}

event zeek_init() &priority=5
	{
	Log::create_stream(PROXY_PROTOCOL_V2::LOG, [$columns=Info, $ev=log_proxy_protocol_v2, $path="proxy_protocol_v2", $policy=log_policy]);

	Analyzer::register_for_ports(Analyzer::ANALYZER_PROXY_PROTOCOL_V2, ports);

	# TODO: To activate the file handle function above, uncomment this.
	# Files::register_protocol(Analyzer::ANALYZER_PROXY_PROTOCOL_V2, [$get_file_handle=PROXY_PROTOCOL_V2::get_file_handle ]);
	}

# Initialize logging state.
hook set_session(c: connection)
	{
	if ( c?$proxy_protocol_v2 )
		return;

	c$proxy_protocol_v2 = Info($ts=network_time(), $uid=c$uid, $id=c$id);
	Conn::register_removal_hook(c, finalize_proxy_protocol_v2);
	}

function emit_log(c: connection)
	{
	if ( ! c?$proxy_protocol_v2 )
		return;

	Log::write(PROXY_PROTOCOL_V2::LOG, c$proxy_protocol_v2);
	delete c$proxy_protocol_v2;
	}

# Example event defined in proxy_protocol_v2.evt.
event PROXY_PROTOCOL_V2::message(c: connection, is_orig: bool, payload: string)
	{
	hook set_session(c);

	local info = c$proxy_protocol_v2;
	if ( is_orig )
		info$request = payload;
	else
		info$reply = payload;
	}

hook finalize_proxy_protocol_v2(c: connection)
	{
	# TODO: For UDP protocols, you may want to do this after every request
	# and/or reply.
	emit_log(c);
	}
