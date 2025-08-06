# @TEST-DOC: Check that the PROXY_PROTOCOL_V2 analyzer is available.
#
# @TEST-EXEC: zeek -NN | grep -Eqi 'ANALYZER_PROXY_PROTOCOL_V2'
