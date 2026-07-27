/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * MULTITRANSPORT PDUs
 *
 * Copyright 2014 Dell Software <Mike.McDonald@software.dell.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <winpr/assert.h>
#include <winpr/synch.h>
#include <freerdp/config.h>
#include <freerdp/channels/channels.h>
#include <freerdp/channels/drdynvc.h>
#include <freerdp/log.h>

#include "settings.h"
#include "rdp.h"
#include "multitransport.h"
#include "rdpudp.h"

#define MULTITRANSPORT_MAX_DVC_ROUTES 1024
#define MULTITRANSPORT_POLL_INTERVAL_MS 25

typedef struct
{
	rdpUdpTunnel* tunnel;
	UINT32 requestId;
	UINT16 requestedProtocol;
	BOOL responseSent;
	BOOL abortSent;
	BOOL failureRecorded;
	rdpUdpTunnelSnapshot lastSnapshot;
} rdpMultitransportTunnel;

typedef struct
{
	UINT32 channelId;
	UINT32 tunnelMask;
} rdpMultitransportRoute;

struct rdp_multitransport
{
	rdpRdp* rdp;

	MultiTransportRequestCb MtRequest;
	MultiTransportResponseCb MtResponse;

	/* server-side data */
	UINT32 reliableReqId;

	BYTE reliableCookie[RDPUDP_COOKIE_LEN];
	BYTE reliableCookieHash[RDPUDP_COOKIE_HASHLEN];

	rdpMultitransportTunnel reliable;
	rdpMultitransportTunnel lossy;
	HANDLE pollTimer;
	BOOL timerStarted;
	FreeRDPTransportPhase phase;
	UINT32 requestedMask;
	UINT32 readyMask;
	UINT32 activeMask;
	UINT32 softSyncMask;
	UINT32 failureStage;
	HRESULT tunnelHr;
	INT32 socketError;
	BOOL softSyncResponsePending;
	BOOL reconnectRequested;
	BOOL downgradedToTcp;
	UINT16 drdynvcChannelId;
	rdpMultitransportRoute pendingRoutes[MULTITRANSPORT_MAX_DVC_ROUTES];
	size_t pendingRouteCount;
	rdpMultitransportRoute activeRoutes[MULTITRANSPORT_MAX_DVC_ROUTES];
	size_t activeRouteCount;
	CRITICAL_SECTION lock;
	BOOL lockInitialized;
};

enum
{
	RDPTUNNEL_ACTION_CREATEREQUEST = 0x00,
	RDPTUNNEL_ACTION_CREATERESPONSE = 0x01,
	RDPTUNNEL_ACTION_DATA = 0x02
};

#define TAG FREERDP_TAG("core.multitransport")

static UINT32 multitransport_mask_from_snapshot(const rdpUdpTunnelSnapshot* snapshot)
{
	return snapshot ? snapshot->kind : 0;
}

static UINT32 multitransport_mask_from_protocol(UINT16 protocol, const rdpUdpTunnel* tunnel)
{
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECL)
		return FREERDP_UDP_MASK_LOSSY;
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECR)
	{
		rdpUdpTunnelSnapshot snapshot = WINPR_C_ARRAY_INIT;
		rdpudp_tunnel_snapshot(tunnel, &snapshot);
		return snapshot.kind ? snapshot.kind : FREERDP_UDP_MASK_RELIABLE;
	}
	return 0;
}

static rdpMultitransportTunnel* multitransport_slot_for_protocol(rdpMultitransport* multi,
                                                                 UINT16 protocol)
{
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECR)
		return &multi->reliable;
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECL)
		return &multi->lossy;
	return nullptr;
}

static BOOL multitransport_start_timer(rdpMultitransport* multi)
{
	WINPR_ASSERT(multi);
	if (multi->timerStarted)
		return TRUE;
	if (!multi->pollTimer)
		multi->pollTimer = CreateWaitableTimer(nullptr, FALSE, nullptr);
	if (!multi->pollTimer)
		return FALSE;
	LARGE_INTEGER due = WINPR_C_ARRAY_INIT;
	due.QuadPart = -(INT64)MULTITRANSPORT_POLL_INTERVAL_MS * 10000;
	if (!SetWaitableTimer(multi->pollTimer, &due, MULTITRANSPORT_POLL_INTERVAL_MS, nullptr, nullptr,
	                      FALSE))
		return FALSE;
	multi->timerStarted = TRUE;
	return TRUE;
}

static UINT32 multitransport_route_mask(const rdpMultitransportRoute* routes, size_t count,
                                        UINT32 channelId)
{
	for (size_t index = 0; index < count; index++)
	{
		if (routes[index].channelId == channelId)
			return routes[index].tunnelMask;
	}
	return 0;
}

static BOOL multitransport_parse_dvc_data_id(const BYTE* data, size_t length, UINT32* channelId)
{
	if (!data || !channelId || length < 2)
		return FALSE;
	const UINT8 command = data[0] >> 4u;
	if (command != DATA_FIRST_PDU && command != DATA_PDU &&
	    command != DATA_FIRST_COMPRESSED_PDU && command != DATA_COMPRESSED_PDU)
		return FALSE;
	const UINT8 cbChannelId = data[0] & 0x03u;
	const size_t idBytes = cbChannelId == 0 ? 1u : (cbChannelId == 1 ? 2u : 4u);
	if (cbChannelId == 3 || length < 1u + idBytes)
		return FALSE;
	wStream buffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&buffer, (BYTE*)data + 1, length - 1);
	switch (idBytes)
	{
		case 1:
		{
			UINT8 id = 0;
			Stream_Read_UINT8(s, id);
			*channelId = id;
			break;
		}
		case 2:
		{
			UINT16 id = 0;
			Stream_Read_UINT16(s, id);
			*channelId = id;
			break;
		}
		default:
			Stream_Read_UINT32(s, *channelId);
			break;
	}
	return TRUE;
}

state_run_t multitransport_recv_request(rdpMultitransport* multi, wStream* s)
{
	WINPR_ASSERT(multi);
	rdpSettings* settings = multi->rdp->settings;

	if (freerdp_settings_get_bool(settings, FreeRDP_ServerMode))
	{
		WLog_ERR(TAG, "not expecting a multi-transport request in server mode");
		return STATE_RUN_FAILED;
	}

	if (!Stream_CheckAndLogRequiredLength(TAG, s, 24))
		return STATE_RUN_FAILED;

	UINT32 requestId = 0;
	UINT16 requestedProto = 0;
	UINT16 reserved = 0;
	const BYTE* cookie = nullptr;

	Stream_Read_UINT32(s, requestId);      /* requestId (4 bytes) */
	Stream_Read_UINT16(s, requestedProto); /* requestedProtocol (2 bytes) */
	Stream_Read_UINT16(s, reserved);       /* reserved (2 bytes) */
	cookie = Stream_ConstPointer(s);
	Stream_Seek(s, RDPUDP_COOKIE_LEN); /* securityCookie (16 bytes) */
	if (reserved != 0)
	{
		/*
		 * If the reserved filed is not 0 the request PDU seems to contain some extra data.
		 * If the reserved value is 1, then two bytes of 0 (probably a version field)
		 * are followed by a JSON payload (not null terminated, until the end of the packet.
		 * There seems to be no dedicated length field)
		 *
		 * for now just ignore all that
		 */
		WLog_WARN(TAG,
		          "reserved is %" PRIu16 " instead of 0, skipping %" PRIuz "bytes of unknown data",
		          reserved, Stream_GetRemainingLength(s));
		if (!Stream_SafeSeek(s, Stream_GetRemainingLength(s)))
			return STATE_RUN_FAILED;
	}

	WINPR_ASSERT(multi->MtRequest);
	return multi->MtRequest(multi, requestId, requestedProto, cookie);
}

static BOOL multitransport_request_send(rdpMultitransport* multi, UINT32 reqId, UINT16 reqProto,
                                        const BYTE* cookie)
{
	WINPR_ASSERT(multi);
	UINT16 sec_flags = 0;
	wStream* s = rdp_message_channel_pdu_init(multi->rdp, &sec_flags);
	if (!s)
		return FALSE;

	if (!Stream_EnsureRemainingCapacity(s, 24))
	{
		Stream_Release(s);
		return FALSE;
	}

	Stream_Write_UINT32(s, reqId);              /* requestId (4 bytes) */
	Stream_Write_UINT16(s, reqProto);           /* requestedProtocol (2 bytes) */
	Stream_Zero(s, 2);                          /* reserved (2 bytes) */
	Stream_Write(s, cookie, RDPUDP_COOKIE_LEN); /* securityCookie (16 bytes) */

	return rdp_send_message_channel_pdu(multi->rdp, s, sec_flags | SEC_TRANSPORT_REQ);
}

state_run_t multitransport_server_request(rdpMultitransport* multi, UINT16 reqProto)
{
	WINPR_ASSERT(multi);

	/* TODO: move this static variable to the listener */
	static UINT32 reqId = 0;

	if (reqProto == INITIATE_REQUEST_PROTOCOL_UDPFECR)
	{
		multi->reliableReqId = reqId++;
		if (winpr_RAND(multi->reliableCookie, sizeof(multi->reliableCookie)) < 0)
			return STATE_RUN_FAILED;

		return multitransport_request_send(multi, multi->reliableReqId, reqProto,
		                                   multi->reliableCookie)
		           ? STATE_RUN_SUCCESS
		           : STATE_RUN_FAILED;
	}

	WLog_ERR(TAG, "only reliable transport is supported");
	return STATE_RUN_CONTINUE;
}

BOOL multitransport_client_send_response(rdpMultitransport* multi, UINT32 reqId, HRESULT hr)
{
	WINPR_ASSERT(multi);

	UINT16 sec_flags = 0;
	wStream* s = rdp_message_channel_pdu_init(multi->rdp, &sec_flags);
	if (!s)
		return FALSE;

	if (!Stream_EnsureRemainingCapacity(s, 28))
	{
		Stream_Release(s);
		return FALSE;
	}

	Stream_Write_UINT32(s, reqId); /* requestId (4 bytes) */

	/* [MS-RDPBCGR] 2.2.15.2 Client Initiate Multitransport Response PDU defines this as 4byte
	 * UNSIGNED but https://learn.microsoft.com/en-us/windows/win32/learnwin32/error-codes-in-com
	 * defines this as signed... assume the spec is (implicitly) assuming twos complement. */
	Stream_Write_INT32(s, hr); /* HResult (4 bytes) */
	return rdp_send_message_channel_pdu(multi->rdp, s, sec_flags | SEC_TRANSPORT_RSP);
}

state_run_t multitransport_recv_response(rdpMultitransport* multi, wStream* s)
{
	WINPR_ASSERT(multi && multi->rdp);
	WINPR_ASSERT(s);

	rdpSettings* settings = multi->rdp->settings;
	WINPR_ASSERT(settings);

	if (!freerdp_settings_get_bool(settings, FreeRDP_ServerMode))
	{
		WLog_ERR(TAG, "client is not expecting a multi-transport resp packet");
		return STATE_RUN_FAILED;
	}

	if (!Stream_CheckAndLogRequiredLength(TAG, s, 8))
		return STATE_RUN_FAILED;

	UINT32 requestId = 0;
	UINT32 hr = 0;

	Stream_Read_UINT32(s, requestId); /* requestId (4 bytes) */
	Stream_Read_UINT32(s, hr);        /* hrResponse (4 bytes) */

	state_run_t res = STATE_RUN_SUCCESS;
	IFCALLRET(multi->MtResponse, res, multi, requestId, hr);
	return res;
}

static state_run_t multitransport_client_start_udp(rdpMultitransport* multi, UINT32 reqId,
                                                   UINT16 reqProto, const BYTE* cookie)
{
	WINPR_ASSERT(multi);
	rdpMultitransportTunnel* slot = multitransport_slot_for_protocol(multi, reqProto);
	if (!slot || slot->tunnel || multi->downgradedToTcp)
		return multitransport_client_send_response(multi, reqId, E_ABORT) ? STATE_RUN_SUCCESS
		                                                                  : STATE_RUN_FAILED;

	slot->requestId = reqId;
	slot->requestedProtocol = reqProto;
	slot->tunnel = rdpudp_tunnel_begin(multi->rdp, reqId, reqProto, cookie);
	if (!slot->tunnel || !multitransport_start_timer(multi))
	{
		rdpudp_tunnel_free(slot->tunnel);
		slot->tunnel = nullptr;
		slot->responseSent = TRUE;
		multi->failureStage = RDPUDP_CLIENT_FAILURE_RESOURCE;
		return multitransport_client_send_response(multi, reqId, E_ABORT) ? STATE_RUN_SUCCESS
		                                                                  : STATE_RUN_FAILED;
	}

	multi->requestedMask |= reqProto == INITIATE_REQUEST_PROTOCOL_UDPFECL
	                            ? FREERDP_UDP_MASK_LOSSY
	                            : FREERDP_UDP_MASK_RELIABLE;
	multi->phase = FREERDP_TRANSPORT_PHASE_NEGOTIATING;
	WLog_INFO(TAG, "started asynchronous RDP-UDP request id=%" PRIu32 " protocol=0x%04" PRIx16,
	          reqId, reqProto);
	return STATE_RUN_SUCCESS;
}

static state_run_t multitransport_server_handle_response(rdpMultitransport* multi,
                                                         WINPR_ATTR_UNUSED UINT32 reqId,
                                                         WINPR_ATTR_UNUSED UINT32 hrResponse)
{
	rdpRdp* rdp = multi->rdp;

	if (!rdp_server_transition_to_state(rdp, CONNECTION_STATE_CAPABILITIES_EXCHANGE_DEMAND_ACTIVE))
		return STATE_RUN_FAILED;

	return STATE_RUN_CONTINUE;
}

size_t multitransport_get_event_handles(rdpMultitransport* multi, HANDLE* handles, size_t count)
{
	if (!multi || !handles)
		return 0;
	size_t used = 0;
	const HANDLE reliable = rdpudp_tunnel_get_event(multi->reliable.tunnel);
	const HANDLE lossy = rdpudp_tunnel_get_event(multi->lossy.tunnel);
	if (reliable && used < count)
		handles[used++] = reliable;
	if (lossy && used < count)
		handles[used++] = lossy;
	if (multi->timerStarted && multi->pollTimer && used < count)
		handles[used++] = multi->pollTimer;
	return used;
}

static BOOL multitransport_deliver_tunnel_data(rdpMultitransport* multi,
                                               rdpMultitransportTunnel* slot)
{
	WINPR_ASSERT(multi);
	WINPR_ASSERT(slot);
	BYTE data[UINT16_MAX] = { 0 };
	size_t length = 0;
	while (rdpudp_tunnel_pop_data(slot->tunnel, data, sizeof(data), &length))
	{
		UINT32 channelId = 0;
		const UINT32 tunnelMask = multitransport_mask_from_protocol(slot->requestedProtocol,
		                                                               slot->tunnel);
		if (!multitransport_parse_dvc_data_id(data, length, &channelId) ||
		    multitransport_route_mask(multi->activeRoutes, multi->activeRouteCount, channelId) !=
		        tunnelMask)
		{
			multi->failureStage = 101; /* invalid or misrouted UDP DVC PDU */
			return FALSE;
		}

		if (multi->drdynvcChannelId == 0)
		{
			freerdp* instance = multi->rdp->context ? multi->rdp->context->instance : nullptr;
			if (instance)
				multi->drdynvcChannelId =
				    freerdp_channels_get_id_by_name(instance, DRDYNVC_SVC_CHANNEL_NAME);
		}
		if (multi->drdynvcChannelId == 0 ||
		    !freerdp_channels_data(multi->rdp->context->instance, multi->drdynvcChannelId, data,
		                           length, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST, length))
		{
			multi->failureStage = 102; /* main-loop DVC injection failed */
			return FALSE;
		}
	}
	return TRUE;
}

static BOOL multitransport_poll_slot(rdpMultitransport* multi, rdpMultitransportTunnel* slot)
{
	if (!slot->tunnel)
		return TRUE;
	const rdpUdpTunnelState before = rdpudp_tunnel_get_state(slot->tunnel);
	const BOOL pollOk = rdpudp_tunnel_poll(slot->tunnel);
	rdpudp_tunnel_snapshot(slot->tunnel, &slot->lastSnapshot);
	const rdpUdpTunnelState state = rdpudp_tunnel_get_state(slot->tunnel);
	const UINT32 mask = multitransport_mask_from_snapshot(&slot->lastSnapshot);

	if (state == RDPUDP_TUNNEL_STATE_READY && !slot->responseSent)
	{
		if (!multitransport_client_send_response(multi, slot->requestId, 0))
			return FALSE;
		slot->responseSent = TRUE;
		multi->readyMask |= mask;
		multi->phase = FREERDP_TRANSPORT_PHASE_WAITING_SOFT_SYNC;
		WLog_INFO(TAG, "RDP-UDP tunnel ready id=%" PRIu32 " mask=0x%02" PRIx32,
		          slot->requestId, mask);
	}
	else if ((!pollOk || state == RDPUDP_TUNNEL_STATE_FAILED) && !slot->failureRecorded)
	{
		slot->failureRecorded = TRUE;
		multi->failureStage = slot->lastSnapshot.state == RDPUDP_TUNNEL_STATE_FAILED
		                          ? rdpudp_tunnel_stats(slot->tunnel)->failureStage
		                          : 103;
		multi->tunnelHr = rdpudp_tunnel_stats(slot->tunnel)->tunnelHr;
		multi->socketError = rdpudp_tunnel_stats(slot->tunnel)->lastSocketError;
		if (!slot->abortSent)
		{
			if (!multitransport_client_send_response(multi, slot->requestId, E_ABORT))
				return FALSE;
			slot->abortSent = TRUE;
		}
		if ((multi->activeMask & mask) != 0 || before == RDPUDP_TUNNEL_STATE_ACTIVE)
		{
			multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
			multi->reconnectRequested = TRUE;
			return FALSE;
		}
		multi->readyMask &= ~mask;
		multi->requestedMask &= ~mask;
		multi->phase = multi->readyMask != 0 ? FREERDP_TRANSPORT_PHASE_WAITING_SOFT_SYNC
		                                    : FREERDP_TRANSPORT_PHASE_TCP;
	}

	if (state == RDPUDP_TUNNEL_STATE_ACTIVE &&
	    !multitransport_deliver_tunnel_data(multi, slot))
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
		multi->reconnectRequested = TRUE;
		return FALSE;
	}
	return TRUE;
}

int multitransport_check_fds(rdpMultitransport* multi)
{
	if (!multi)
		return 1;
	EnterCriticalSection(&multi->lock);
	const BOOL ok = multitransport_poll_slot(multi, &multi->reliable) &&
	                multitransport_poll_slot(multi, &multi->lossy);
	if (!ok && multi->reconnectRequested && !multi->downgradedToTcp)
		multitransport_force_tcp_reconnect(multi);
	const BOOL reconnect = multi->reconnectRequested;
	LeaveCriticalSection(&multi->lock);
	return reconnect ? -1 : 1;
}

BOOL multitransport_prepare_soft_sync(rdpMultitransport* multi,
                                     const MultitransportSoftSyncList* lists, size_t count,
                                     UINT32* acceptedTunnelTypes, size_t acceptedCapacity,
                                     size_t* acceptedCount)
{
	if (acceptedCount)
		*acceptedCount = 0;
	if (!multi || (!lists && count > 0) || !acceptedCount)
		return FALSE;

	EnterCriticalSection(&multi->lock);
	multi->pendingRouteCount = 0;
	size_t usedTunnels = 0;
	for (size_t listIndex = 0; listIndex < count; listIndex++)
	{
		const MultitransportSoftSyncList* list = &lists[listIndex];
		UINT32 mask = 0;
		if (list->tunnelType == TUNNELTYPE_UDPFECR)
			mask = multi->readyMask & (FREERDP_UDP_MASK_RELIABLE | FREERDP_UDP_MASK_UDP2);
		else if (list->tunnelType == TUNNELTYPE_UDPFECL)
			mask = multi->readyMask & FREERDP_UDP_MASK_LOSSY;
		else
			goto fail;

		if (mask == 0)
			continue;
		if (usedTunnels >= acceptedCapacity)
			goto fail;
		acceptedTunnelTypes[usedTunnels++] = list->tunnelType;
		for (size_t idIndex = 0; idIndex < list->channelCount; idIndex++)
		{
			const UINT32 channelId = list->channelIds[idIndex];
			if (multi->pendingRouteCount >= MULTITRANSPORT_MAX_DVC_ROUTES ||
			    multitransport_route_mask(multi->pendingRoutes, multi->pendingRouteCount, channelId) !=
			        0)
				goto fail;
			multi->pendingRoutes[multi->pendingRouteCount++] =
			    (rdpMultitransportRoute){ .channelId = channelId, .tunnelMask = mask };
		}
	}
	multi->softSyncResponsePending = TRUE;
	*acceptedCount = usedTunnels;
	LeaveCriticalSection(&multi->lock);
	return TRUE;

fail:
	multi->pendingRouteCount = 0;
	multi->softSyncResponsePending = FALSE;
	LeaveCriticalSection(&multi->lock);
	return FALSE;
}

void multitransport_soft_sync_response_complete(rdpMultitransport* multi, BOOL written)
{
	if (!multi)
		return;
	EnterCriticalSection(&multi->lock);
	if (!multi->softSyncResponsePending)
	{
		LeaveCriticalSection(&multi->lock);
		return;
	}
	if (!written)
	{
		multi->pendingRouteCount = 0;
		multi->softSyncResponsePending = FALSE;
		LeaveCriticalSection(&multi->lock);
		return;
	}
	memcpy(multi->activeRoutes, multi->pendingRoutes,
	       multi->pendingRouteCount * sizeof(multi->pendingRoutes[0]));
	multi->activeRouteCount = multi->pendingRouteCount;
	multi->pendingRouteCount = 0;
	multi->softSyncResponsePending = FALSE;
	multi->activeMask = 0;
	for (size_t index = 0; index < multi->activeRouteCount; index++)
		multi->activeMask |= multi->activeRoutes[index].tunnelMask;
	multi->softSyncMask = multi->activeMask;
	if ((multi->activeMask & (FREERDP_UDP_MASK_RELIABLE | FREERDP_UDP_MASK_UDP2)) != 0)
		rdpudp_tunnel_set_active(multi->reliable.tunnel);
	if ((multi->activeMask & FREERDP_UDP_MASK_LOSSY) != 0)
		rdpudp_tunnel_set_active(multi->lossy.tunnel);
	multi->phase = multi->activeMask != 0 ? FREERDP_TRANSPORT_PHASE_ACTIVE
	                                     : FREERDP_TRANSPORT_PHASE_TCP;
	LeaveCriticalSection(&multi->lock);
}

BOOL multitransport_send_dvc_data(rdpMultitransport* multi, UINT32 channelId, const BYTE* data,
                                  size_t length, BOOL* routed)
{
	if (routed)
		*routed = FALSE;
	if (!multi || !routed || !data || length == 0)
		return FALSE;
	EnterCriticalSection(&multi->lock);
	const UINT32 mask = multitransport_route_mask(multi->activeRoutes, multi->activeRouteCount,
	                                               channelId);
	if (mask == 0)
	{
		LeaveCriticalSection(&multi->lock);
		return TRUE;
	}
	*routed = TRUE;
	rdpUdpTunnel* tunnel = (mask & FREERDP_UDP_MASK_LOSSY) != 0 ? multi->lossy.tunnel
	                                                           : multi->reliable.tunnel;
	const BOOL ok = rdpudp_tunnel_get_state(tunnel) == RDPUDP_TUNNEL_STATE_ACTIVE &&
	                rdpudp_tunnel_write_data(tunnel, data, length);
	if (!ok)
	{
		multi->failureStage = 104; /* active tunnel write failed */
		multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
		multi->reconnectRequested = TRUE;
	}
	LeaveCriticalSection(&multi->lock);
	return ok;
}

void multitransport_force_tcp_reconnect(rdpMultitransport* multi)
{
	if (!multi || multi->downgradedToTcp)
		return;
	multi->downgradedToTcp = TRUE;
	multi->reconnectRequested = TRUE;
	multi->phase = FREERDP_TRANSPORT_PHASE_RECONNECTING_TCP;
	multi->activeMask = 0;
	multi->softSyncMask = 0;
	multi->activeRouteCount = 0;
	(void)freerdp_settings_set_bool(multi->rdp->settings, FreeRDP_SupportMultitransport, FALSE);
	(void)freerdp_settings_set_uint32(multi->rdp->settings, FreeRDP_MultitransportFlags, 0);
	rdpudp_tunnel_abort(multi->reliable.tunnel);
	rdpudp_tunnel_abort(multi->lossy.tunnel);
	WLog_WARN(TAG, "active RDP-UDP failed; reconnecting the same FreeRDP instance with TCP only");
}

static void multitransport_write_tunnel_snapshot(INT64* values,
                                                 const rdpMultitransportTunnel* slot)
{
	rdpUdpTunnelSnapshot snapshot = slot ? slot->lastSnapshot : (rdpUdpTunnelSnapshot){ 0 };
	if (slot && slot->tunnel)
		rdpudp_tunnel_snapshot(slot->tunnel, &snapshot);
	values[0] = snapshot.kind;
	values[1] = snapshot.state;
	values[2] = snapshot.negotiatedVersion;
	values[3] = (INT64)snapshot.bytesReceived;
	values[4] = (INT64)snapshot.bytesSent;
	values[5] = (INT64)snapshot.packetsReceived;
	values[6] = (INT64)snapshot.packetsSent;
	values[7] = (INT64)snapshot.retransmits;
	values[8] = (INT64)snapshot.fecRecovered;
	values[9] = (INT64)snapshot.droppedPackets;
	values[10] = (INT64)snapshot.srttMicros;
	values[11] = (INT64)snapshot.idleMillis;
}

void multitransport_get_snapshot(const rdpMultitransport* multi,
                                 INT64 values[FREERDP_TRANSPORT_SNAPSHOT_FIELDS])
{
	if (!values)
		return;
	ZeroMemory(values, sizeof(INT64) * FREERDP_TRANSPORT_SNAPSHOT_FIELDS);
	values[0] = FREERDP_TRANSPORT_SNAPSHOT_VERSION;
	if (!multi)
		return;
	rdpMultitransport* mutable = (rdpMultitransport*)multi;
	EnterCriticalSection(&mutable->lock);
	values[1] = multi->phase;
	values[2] = multi->requestedMask;
	values[3] = multi->readyMask;
	values[4] = multi->activeMask;
	values[5] = multi->softSyncMask;
	values[6] = (multi->downgradedToTcp ? 1 : 0) | (multi->reconnectRequested ? 2 : 0);
	values[7] = freerdp_settings_get_uint32(multi->rdp->settings, FreeRDP_SelectedProtocol);
	values[8] = (INT64)multi->activeRouteCount;
	values[9] = multi->failureStage;
	values[10] = (UINT32)multi->tunnelHr;
	values[11] = multi->socketError;
	multitransport_write_tunnel_snapshot(&values[12], &multi->reliable);
	multitransport_write_tunnel_snapshot(&values[24], &multi->lossy);
	LeaveCriticalSection(&mutable->lock);
}

rdpMultitransport* multitransport_new(rdpRdp* rdp, WINPR_ATTR_UNUSED UINT16 protocol)
{
	WINPR_ASSERT(rdp);

	rdpSettings* settings = rdp->settings;
	WINPR_ASSERT(settings);

	rdpMultitransport* multi = calloc(1, sizeof(rdpMultitransport));
	if (!multi)
		return nullptr;

	if (freerdp_settings_get_bool(settings, FreeRDP_ServerMode))
	{
		multi->MtResponse = multitransport_server_handle_response;
	}
	else
	{
		multi->MtRequest = multitransport_client_start_udp;
	}

	multi->rdp = rdp;
	multi->phase = FREERDP_TRANSPORT_PHASE_TCP;
	InitializeCriticalSection(&multi->lock);
	multi->lockInitialized = TRUE;
	return multi;
}

void multitransport_free(rdpMultitransport* multitransport)
{
	if (!multitransport)
		return;
	if (multitransport->pollTimer)
	{
		(void)CancelWaitableTimer(multitransport->pollTimer);
		(void)CloseHandle(multitransport->pollTimer);
	}
	rdpudp_tunnel_free(multitransport->reliable.tunnel);
	rdpudp_tunnel_free(multitransport->lossy.tunnel);
	if (multitransport->lockInitialized)
		DeleteCriticalSection(&multitransport->lock);
	free(multitransport);
}
