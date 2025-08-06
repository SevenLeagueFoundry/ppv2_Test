# TODO: Use this file to optionally declare signatures activating your analyzer
# (instead of, or in addition to, using a well-known port).
#
# signature dpd_proxy_protocol_v2 {
#     ip-proto == tcp
#     payload /^\x11\x22\x33\x44/ # TODO: Detect your protocol here.
#     enable "PROXY_PROTOCOL_V2"
# }
