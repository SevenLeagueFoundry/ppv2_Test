# Logging Version:

module PROXY_PROTOCOL_V2;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        version: string &log;
        command: string &log;
        family: string &log;
        protocol: string &log;
        src: addr &optional &log;
        src_port: count &optional &log;
        dest: addr &optional &log;
        dest_port: count &optional &log;
        primary_tlv_count: count &optional &log;
        tlvs: vector of string &optional &log;
        sub_tlv_count: count &optional &log;
        header_length: count &optional &log;
        raw: string &optional &log;
    };

    global log_ppv2: event(rec: Info);
}

#ports:
const ports: set[port] = set(5672/tcp, 1883/tcp, 80/tcp);

# Mappings
const ppv2_version_map = { [1] = "Version 1 (Text)", [2] = "Version 2 (Binary)" };
const ppv2_command_map = { [0] = "Local", [1] = "Proxy" };
const ppv2_family_map = { [0] = "Unspecified", [1] = "IPv4", [2] = "IPv6", [3] = "Unix" };
const ppv2_protocol_map = { [0] = "Unspecified", [1] = "TCP", [2] = "UDP" };

# Types
type IPv4Address: record {
    src: addr;
    dest: addr;
    src_port: count;
    dest_port: count;
};

type IPv6Address: record {
    src: addr;
    dest: addr;
    src_port: count;
    dest_port: count;
};

type UNIXAddress: record {
    src: string;
    dest: string;
};

type Sub_TLV: record {
    tag: count;
    length: count;
    value: string;
};

type TLV: record {
    tag: count;
    length: count;
    value: string &optional;
    sub_tlvs: vector of Sub_TLV &optional;
    client: count &optional;
    verify: count &optional;
};

# Attach Info to connection
redef record connection += {
    ppv2: Info &optional;
};

event zeek_init() &priority=5 {
    Analyzer::register_for_ports(Analyzer::ANALYZER_PROXY_PROTOCOL_V2, ports);
    Log::create_stream(PROXY_PROTOCOL_V2::LOG, [$columns=Info, $ev=log_ppv2, $path="proxy_protocol_v2"]);
}

event PROXY_PROTOCOL_V2::header(c: connection, version_command: count, fam_proto: count, header_length: count,raw: string) {
    local version = version_command >> 4;
    local command = version_command & 0x0F;
    local family = fam_proto >> 4;
    local protocol = fam_proto & 0x0F;

    local info: Info;
    info$ts = network_time();
    info$uid = c$uid;
    info$id = c$id;
    info$version = ppv2_version_map[version];
    info$command = ppv2_command_map[command];
    info$family = ppv2_family_map[family];
    info$protocol = ppv2_protocol_map[protocol];

    info$header_length = header_length;
    info$raw = raw;

    c$ppv2 = info;
}

event PROXY_PROTOCOL_V2::ipv4_address_block(c: connection, ipv4_address: IPv4Address &optional) {
    if ( !c?$ppv2)
        return;

    if ( !ipv4_address?$src || !ipv4_address?$dest ) {
        print "Received Proxy Protocol v2 IPv4 address block without source or destination address.";
        return;
    }

    # print fmt("Received Proxy Protocol v2 IPv4 address block from connection: %s", c$id);

    c$ppv2$src = ipv4_address$src;
    c$ppv2$src_port = ipv4_address$src_port;
    c$ppv2$dest = ipv4_address$dest;
    c$ppv2$dest_port = ipv4_address$dest_port;
}

event PROXY_PROTOCOL_V2::tlvs(c: connection, tlvs: vector of TLV) {
    if ( !c?$ppv2 )
        return;

local entries: vector of string = vector();
    local total_sub = 0;

    for (t in tlvs) {
        local s = fmt("tag=0x%02x len=%d", tlvs[t]$tag, tlvs[t]$length);

        if ( tlvs[t]?$value && tlvs[t]$value != "" )
            s += fmt(" val=%s", tlvs[t]$value);

        if ( tlvs[t]?$client )
            s += fmt(" client=0x%02x", tlvs[t]$client);

        if ( tlvs[t]?$verify )
            s += fmt(" verify=0x%02x", tlvs[t]$verify);

        entries += s;

        if ( tlvs[t]?$sub_tlvs ) {
            total_sub += |tlvs[t]$sub_tlvs|;
            # for (st in tlvs[t]$sub_tlvs) {
            #     local sub_s = fmt("  sub-tag=0x%02x len=%d", st$tag, st$length);
            #     if ( st$value != "" )
            #         sub_s += fmt(" val=%s", st$value);
            #     entries += sub_s;
            # }
        }
    }

    c$ppv2$primary_tlv_count = |tlvs|;
    c$ppv2$tlvs = entries;
    c$ppv2$sub_tlv_count = total_sub;
}

# event PROXY_PROTOCOL_V2::raw_bytes(c: connection, raw: string) {
#     if ( !c?$ppv2 )
#         return;

#     print fmt("Received Proxy Protocol v2 raw bytes from connection: %s", c$id);

#     c$ppv2$raw = raw;
# }

event connection_state_remove(c: connection) {
    if ( c?$ppv2 )
        Log::write(PROXY_PROTOCOL_V2::LOG, c$ppv2);
}


# Printing version: 
#  event PROXY_PROTOCOL_V2::header(c: connection, version_command: count, fam_proto: count) {
#     print "Received Proxy Protocol v2 header from connection: ", c$id;

#     local version = version_command >> 4;
#     local command = version_command & 0x0F;

#     local family = fam_proto >> 4;
#     local protocol = fam_proto & 0x0F;

#     print fmt("Version:     %s", ppv2_version_map[version]);
#     print fmt("Command:     %s", ppv2_command_map[command]);
#     print fmt("Family:      %s", ppv2_family_map[family]);
#     print fmt("Protocol:    %s", ppv2_protocol_map[protocol]);
#  }

# event PROXY_PROTOCOL_V2::ipv4_address_block(ipv4_address: IPv4Address &optional) {
#     print fmt("IPv4 Src:    %s:%s", ipv4_address$src, ipv4_address$src_port);
#     print fmt("IPv4 Dest:   %s:%s", ipv4_address$dest, ipv4_address$dest_port);
# }
# event PROXY_PROTOCOL_V2::ipv6_address_block(ipv6_address: IPv6Address &optional) {
#     print fmt("IPv6 Src:    %s:%s", ipv6_address$src, ipv6_address$src_port);
#     print fmt("IPv6 Dest:   %s:%s", ipv6_address$dest, ipv6_address$dest_port);
# }  
# event PROXY_PROTOCOL_V2::unix_address_block(unix_address: UnixAddress &optional) {
#     print fmt("Unix Src:    %s", unix_address$src);
#     print fmt("Unix Dest:   %s", unix_address$dest);
# }

# event PROXY_PROTOCOL_V2::tlvs(tlvs: vector of TLV) {

#     local total_sub_tlvs = 0;

#     for (i in tlvs) {
#         print fmt("TLV Tag:    0x%02x", tlvs[i]$tag);
#         print fmt("TLV Length: 0x%02x", tlvs[i]$length);
#         if (tlvs[i]?$value && tlvs[i]$value != "") {
#             print fmt("TLV Value:  %s", tlvs[i]$value);
#         }
#         if (tlvs[i]?$client) {
#             print fmt("TLV Client: 0x%02x", tlvs[i]$client);
#         }
#         if (tlvs[i]?$verify) {
#             print fmt("TLV Verify: 0x%02x", tlvs[i]$verify);
#         }
#         if (tlvs[i]?$sub_tlvs) {
#             for (j in tlvs) {
#                 print fmt("  Sub-TLV Tag:    0x%02x", tlvs[i]$sub_tlvs[j]$tag);
#                 print fmt("  Sub-TLV Length: 0x%02x", tlvs[i]$sub_tlvs[j]$length);
#                 if (tlvs[i]$sub_tlvs[j]$value != "") {
#                     print fmt("  Sub-TLV Value:  %s", tlvs[i]$sub_tlvs[j]$value);
#                 }
#             }
#             total_sub_tlvs += |tlvs[i]$sub_tlvs|;
#         }
#     }
#     print fmt("Received %d TLVs:", |tlvs|);
#     print fmt("Received %d sub-TLVs:", total_sub_tlvs);
# }

#     local command = version_command & 0x0F;

#     local family = fam_proto >> 4;
#     local protocol = fam_proto & 0x0F;

#     print fmt("Version:     %s", ppv2_version_map[version]);
#     print fmt("Command:     %s", ppv2_command_map[command]);
#     print fmt("Family:      %s", ppv2_family_map[family]);
#     print fmt("Protocol:    %s", ppv2_protocol_map[protocol]);
# }

# event PROXY_PROTOCOL_V2::ipv4_address_block(ipv4_address: IPv4Address &optional) {
#     print fmt("IPv4 Src:   %s:%s", ipv4_address$src, ipv4_address$src_port);
#     print fmt("IPv4 Dest:  %s:%s", ipv4_address$dest, ipv4_address$dest_port);
# }

# event PROXY_PROTOCOL_V2::ipv6_address_block(ipv6_address: IPv6Address &optional) {
#     print fmt("IPv6 Src:   %s:%s", ipv6_address$src, ipv6_address$src_port);
#     print fmt("IPv6 Dest:  %s:%s", ipv6_address$dest, ipv6_address$dest_port);
# }

# event PROXY_PROTOCOL_V2::unix_address_block(unix_address: UnixAddress &optional) {
#     print fmt("Unix Src:   %s", unix_address$src);
#     print fmt("Unix Dest:  %s", unix_address$dest);
# }
