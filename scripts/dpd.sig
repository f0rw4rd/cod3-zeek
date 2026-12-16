# Content-based detection so CODESYS is analyzed on non-standard ports
# (OEMs move the runtime and gateway ports). The analyzers still confirm
# only on a valid datagram / gateway frame.

# Block driver over TCP: magic 00 01 17 e8, u32 length, datagram start 0xC5.
signature codesys_tcp {
	ip-proto == tcp
	payload /^\x00\x01\x17\xe8[\x00-\xff]{4}\xc5/
	enable "CODESYS_TCP"
}

# Gateway: client frames start with 6b 6a 77 b6.
signature codesys_gateway {
	ip-proto == tcp
	payload /^\x6b\x6a\x77\xb6/
	enable "CODESYS_GATEWAY"
}

# Schneider CmpBlkDrvTcp: the device greets first with [u32 BE len][0xC5 ...].
signature codesys_se {
	ip-proto == tcp
	tcp-state responder
	payload /^\x00\x00[\x00-\x02][\x00-\xff]\xc5[\x00-\xff]{2}[\x01-\x04\x40]\x00/
	enable "CODESYS_SE"
}

# Datagram over UDP: 0xC5, msg_type 0x02/0x03/0x04/0x40, reserved 0x00.
signature codesys_udp {
	ip-proto == udp
	payload /^\xc5[\x00-\xff]{2}[\x02\x03\x04\x40]\x00/
	enable "CODESYS_UDP"
}
