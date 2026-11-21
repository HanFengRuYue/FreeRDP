/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * RDP-UDP client bootstrap
 *
 * Licensed under the Apache License, Version 2.0
 */

#ifndef FREERDP_LIB_CORE_RDPUDP_H
#define FREERDP_LIB_CORE_RDPUDP_H

#include <freerdp/api.h>
#include <freerdp/freerdp.h>

#include <winpr/wtypes.h>
#include <winpr/stream.h>
#include <winpr/winsock.h>

#include "multitransport.h"

typedef struct rdp_udp_tunnel rdpUdpTunnel;

typedef enum
{
	RDPUDP_TUNNEL_STATE_IDLE = 0,
	RDPUDP_TUNNEL_STATE_SYN_SENT = 1,
	RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE = 2,
	RDPUDP_TUNNEL_STATE_RDPEMT_CREATE = 3,
	RDPUDP_TUNNEL_STATE_READY = 4,
	RDPUDP_TUNNEL_STATE_ACTIVE = 5,
	RDPUDP_TUNNEL_STATE_FAILED = 6,
	RDPUDP_TUNNEL_STATE_CLOSED = 7
} rdpUdpTunnelState;

typedef struct
{
	UINT32 kind;
	UINT32 state;
	UINT32 negotiatedVersion;
	UINT64 bytesReceived;
	UINT64 bytesSent;
	UINT64 packetsReceived;
	UINT64 packetsSent;
	UINT64 retransmits;
	UINT64 fecRecovered;
	UINT64 droppedPackets;
	UINT64 srttMicros;
	UINT64 idleMillis;
} rdpUdpTunnelSnapshot;

enum
{
	RDPUDP_CLIENT_FAILURE_NONE = 0,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_PROTOCOL = 1,
	RDPUDP_CLIENT_FAILURE_INVALID_ENDPOINT = 2,
	RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT = 3,
	RDPUDP_CLIENT_FAILURE_SYN_SEND = 4,
	RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT = 5,
	RDPUDP_CLIENT_FAILURE_SYN_RECV = 6,
	RDPUDP_CLIENT_FAILURE_SYN_PARSE = 7,
	RDPUDP_CLIENT_FAILURE_RESOURCE = 8,
	RDPUDP_CLIENT_FAILURE_FINAL_ACK = 9,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_VERSION = 10,
	RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE = 11,
	RDPUDP_CLIENT_FAILURE_TUNNEL_REQUEST = 12,
	RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE = 13,
	RDPUDP_CLIENT_FAILURE_TUNNEL_HR = 14,
	RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT = 15,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_ROUTE = 16
};

typedef struct
{
	BOOL socketOpened;
	BOOL synAckReceived;
	BOOL tlsHandshakeSucceeded;
	BOOL tunnelCreateSucceeded;
	BOOL lossy;
	UINT16 requestedProtocol;
	UINT16 negotiatedVersion;
	UINT16 upstreamMtu;
	UINT32 initialSequence;
	UINT32 serverInitialSequence;
	UINT64 packetsSent;
	UINT64 packetsReceived;
	UINT64 bytesSent;
	UINT64 bytesReceived;
	UINT64 retransmits;
	UINT64 fecRecovered;
	UINT64 droppedPackets;
	UINT64 srttMicros;
	UINT32 failureStage;
	HRESULT tunnelHr;
	int lastSocketError;
} rdpUdpClientBootstrapResult;

WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnel* rdpudp_tunnel_begin(rdpRdp* rdp, UINT32 requestId,
                                                UINT16 requestedProtocol,
                                                const BYTE cookie[RDPUDP_COOKIE_LEN]);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_poll(rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL HANDLE rdpudp_tunnel_get_event(const rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnelState rdpudp_tunnel_get_state(const rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL wStream* rdpudp_tunnel_pop_stream(rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_pop_autodetect(rdpUdpTunnel* tunnel, BYTE* data, size_t capacity,
                                                size_t* length);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL UINT32 rdpudp_tunnel_next_timeout_ms(const rdpUdpTunnel* tunnel, UINT64 nowMs);

FREERDP_LOCAL void rdpudp_tunnel_set_active(rdpUdpTunnel* tunnel);

FREERDP_LOCAL void rdpudp_tunnel_mark_failed(rdpUdpTunnel* tunnel, UINT32 stage);

FREERDP_LOCAL void rdpudp_tunnel_snapshot(const rdpUdpTunnel* tunnel,
                                          rdpUdpTunnelSnapshot* snapshot);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL size_t rdpudp_tunnel_max_dvc_pdu_size(const rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_write_data(rdpUdpTunnel* tunnel, const BYTE* data, size_t length);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_write_subheader(rdpUdpTunnel* tunnel, const BYTE* subHeader,
                                                 size_t subHeaderLength);

FREERDP_LOCAL void rdpudp_tunnel_abort(rdpUdpTunnel* tunnel);

FREERDP_LOCAL const rdpUdpClientBootstrapResult* rdpudp_tunnel_stats(const rdpUdpTunnel* tunnel);

FREERDP_LOCAL void rdpudp_tunnel_free(rdpUdpTunnel* tunnel);

/* Deterministic wire-codec entry points used by the native protocol tests and fuzz harnesses. */
FREERDP_API BOOL rdpudp_test_write_syn(wStream* s, UINT16 requestedProtocol,
                                       const BYTE cookie[RDPUDP_COOKIE_LEN],
                                       UINT32* initialSequence);
FREERDP_API BOOL rdpudp_test_parse_syn_ack(const BYTE* data, size_t length,
                                           UINT32 initialSequence,
                                           rdpUdpClientBootstrapResult* result);
WINPR_ATTR_NODISCARD
FREERDP_API SOCKET rdpudp_test_connect_socket(rdpRdp* rdp, int* lastSocketError,
                                              UINT32* failureStage);
FREERDP_API UINT16 rdpudp_test_sequence16_distance(UINT16 from, UINT16 to);
FREERDP_API UINT32 rdpudp_test_sequence32_distance(UINT32 from, UINT32 to);
FREERDP_API BOOL rdpudp_test_write_create_request(wStream* s, UINT32 requestId,
                                                  const BYTE cookie[RDPUDP_COOKIE_LEN]);
FREERDP_API UINT8 rdpudp_test_v3_encode_prefix(UINT8 packetType, UINT8 shortLength);
FREERDP_API BOOL rdpudp_test_v3_decode_prefix(UINT8 prefix, UINT8* packetType,
                                              UINT8* shortLength);
FREERDP_API BOOL rdpudp_test_v1_encode_ack_vector(BOOL receivedData, UINT32 ackVectorStart,
                                                  UINT32 recvSequence, UINT32 recvAckHigh,
                                                  const UINT32* presentSeqs, size_t presentCount,
                                                  size_t maxRoom, BYTE* out, size_t outCapacity,
                                                  size_t* outLength);
FREERDP_API BOOL rdpudp_test_v1_decode_ack_vector(UINT32 sourceAck, const BYTE* vector,
                                                  size_t vectorSize, const UINT32* pendingSeqs,
                                                  size_t pendingCount, BOOL* ackedOut);
FREERDP_API BOOL rdpudp_test_v1_send_segment_large_ack_vector(UINT16 negotiatedMtu,
                                                              size_t alternatingGaps,
                                                              size_t payloadLen,
                                                              size_t* wireLenOut);
FREERDP_API BOOL rdpudp_test_v1_lossy_skip_missing(UINT32 initialSeq, UINT32 arrivedSeq,
                                                   UINT32* recvSeqOut, UINT32* recvReadSeqOut,
                                                   UINT64* droppedOut);
FREERDP_API BOOL rdpudp_test_v1_recv_edge_cases(void);
FREERDP_API BOOL rdpudp_test_v3_sequence_and_wire(void);
FREERDP_API BOOL rdpudp_test_dtls_bio_timers(void);
FREERDP_API BOOL rdpudp_test_rdpemt_wire_frames(size_t framePayloadLen, BOOL withSubHeader,
                                                size_t* queuedFramesOut, size_t* queuedBytesOut,
                                                size_t* autoDetectCountOut);
FREERDP_API BOOL rdpudp_test_pop_stream_and_bounds(void);
FREERDP_API BOOL rdpudp_test_adaptive_poll_pacing(void);
FREERDP_API BOOL rdpudp_test_ack_coalescing(void);
FREERDP_API size_t rdpudp_test_lossy_max_dvc_pdu_size(UINT16 negotiatedMtu);

/* Internal deterministic test helpers shared between rdpudp.c and multitransport.c tests. */
WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnel* rdpudp_test_mock_tunnel_new(UINT16 requestedProtocol,
                                                        UINT16 negotiatedVersion,
                                                        rdpUdpTunnelState state, UINT64 nowMs);
FREERDP_LOCAL void rdpudp_test_mock_tunnel_set_state(rdpUdpTunnel* tunnel, rdpUdpTunnelState state,
                                                     UINT64 nowMs);
FREERDP_LOCAL void rdpudp_test_mock_tunnel_set_pending_tx(rdpUdpTunnel* tunnel, BOOL hasPending,
                                                          UINT64 sentAtMs);
WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_test_mock_tunnel_push_rx(rdpUdpTunnel* tunnel, const BYTE* data,
                                                   size_t length);

#endif /* FREERDP_LIB_CORE_RDPUDP_H */
