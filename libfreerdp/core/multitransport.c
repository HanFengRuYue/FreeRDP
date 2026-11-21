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
#include <freerdp/multitransport.h>

#include "settings.h"
#include "rdp.h"
#include "autodetect.h"
#include "multitransport.h"
#include "rdpudp.h"

#define MULTITRANSPORT_MAX_DVC_ROUTES 1024
#define MULTITRANSPORT_POLL_INTERVAL_MS 25
#define MULTITRANSPORT_MAX_POLL_INTERVAL_MS 8000
#define MULTITRANSPORT_TIMER_EARLY_JITTER_MS 20
#define MULTITRANSPORT_TIMER_PULL_SLACK_MS 10
#define MULTITRANSPORT_TIMER_RELAX_HYSTERESIS_MS 500
#define MULTITRANSPORT_INLINE_DVC_BATCH 32
#define MULTITRANSPORT_MAX_STATIC_VC_FRAMES 256
#define MULTITRANSPORT_MAX_STATIC_VC_BYTES (16u * 1024u * 1024u)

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

typedef struct multitransport_static_vc_frame
{
	struct multitransport_static_vc_frame* next;
	UINT16 staticChannelId;
	size_t length;
	BYTE data[];
} multitransportStaticVcFrame;

typedef struct
{
	UINT32 tunnelType;
	wStream* stream;
} multitransportDvcItem;

typedef struct
{
	multitransportDvcItem inlineItems[MULTITRANSPORT_INLINE_DVC_BATCH];
	multitransportDvcItem* items;
	size_t count;
	size_t capacity;
} multitransportDvcBatch;

typedef struct multitransport_autodetect_item
{
	struct multitransport_autodetect_item* next;
	RDP_TRANSPORT_TYPE transport;
	size_t length;
	BYTE data[];
} multitransportAutoDetectItem;

typedef struct
{
	BOOL valid;
	UINT32 requestId;
	HRESULT hr;
} multitransportPendingResponse;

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
	UINT32 timerPeriodMs;
	UINT64 timerDeadlineMs;
	HANDLE staticVcEvent;
	multitransportStaticVcFrame* staticVcHead;
	multitransportStaticVcFrame* staticVcTail;
	size_t staticVcQueuedFrames;
	size_t staticVcQueuedBytes;
	FreeRDP_MultitransportDvcCallbacks dvcCallbacks;
	void* dvcCustom;
	FreeRDPTransportPhase phase;
	UINT32 requestedMask;
	UINT32 readyMask;
	UINT32 activeMask;
	UINT32 softSyncMask;
	UINT32 failureStage;
	UINT32 selectedProtocol;
	BOOL multitransportEnabled;
	HRESULT tunnelHr;
	INT32 socketError;
	BOOL softSyncResponsePending;
	BOOL reconnectRequested;
	BOOL downgradedToTcp;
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

static UINT32 multitransport_slot_all_mask(const rdpMultitransport* multi,
                                           const rdpMultitransportTunnel* slot)
{
	if (!multi || !slot)
		return 0;
	if (slot == &multi->lossy)
		return FREERDP_UDP_MASK_LOSSY;
	if (slot == &multi->reliable)
		return FREERDP_UDP_MASK_RELIABLE | FREERDP_UDP_MASK_UDP2;
	return 0;
}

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

static UINT32 multitransport_tunnel_type_from_protocol(UINT16 protocol)
{
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECL)
		return TUNNELTYPE_UDPFECL;
	if (protocol == INITIATE_REQUEST_PROTOCOL_UDPFECR)
		return TUNNELTYPE_UDPFECR;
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

static rdpMultitransportTunnel* multitransport_slot_for_tunnel_type(rdpMultitransport* multi,
                                                                    UINT32 tunnelType)
{
	if (tunnelType == TUNNELTYPE_UDPFECR)
		return &multi->reliable;
	if (tunnelType == TUNNELTYPE_UDPFECL)
		return &multi->lossy;
	return nullptr;
}

static void multitransport_cancel_timer_locked(rdpMultitransport* multi)
{
	if (multi->pollTimer && multi->timerStarted)
	{
		if (!CancelWaitableTimer(multi->pollTimer))
			WLog_DBG(TAG, "CancelWaitableTimer failed");
#if !defined(_WIN32) && !defined(__APPLE__)
		/* WinPR CancelWaitableTimer is a no-op on Linux/POSIX; explicitly disarm timerfd/POSIX. */
		const LARGE_INTEGER disarm = WINPR_C_ARRAY_INIT;
		if (!SetWaitableTimer(multi->pollTimer, &disarm, 0, nullptr, nullptr, FALSE))
			WLog_DBG(TAG, "SetWaitableTimer disarm failed");
#endif
		multi->timerStarted = FALSE;
		multi->timerPeriodMs = 0;
		multi->timerDeadlineMs = 0;
	}
}

static BOOL multitransport_update_timer_locked(rdpMultitransport* multi)
{
	WINPR_ASSERT(multi);
	const UINT64 nowMs = GetTickCount64();
	UINT32 nextMs = UINT32_MAX;
	if (multi->reliable.tunnel)
	{
		const UINT32 t = rdpudp_tunnel_next_timeout_ms(multi->reliable.tunnel, nowMs);
		if (t < nextMs)
			nextMs = t;
	}
	if (multi->lossy.tunnel)
	{
		const UINT32 t = rdpudp_tunnel_next_timeout_ms(multi->lossy.tunnel, nowMs);
		if (t < nextMs)
			nextMs = t;
	}
	if (nextMs == UINT32_MAX)
	{
		multitransport_cancel_timer_locked(multi);
		return TRUE;
	}

	if (nextMs < MULTITRANSPORT_POLL_INTERVAL_MS)
		nextMs = MULTITRANSPORT_POLL_INTERVAL_MS;
	if (nextMs > MULTITRANSPORT_MAX_POLL_INTERVAL_MS)
		nextMs = MULTITRANSPORT_MAX_POLL_INTERVAL_MS;

	const UINT64 desiredDeadline = nowMs + nextMs;
	UINT64 effectiveFireMs = multi->timerDeadlineMs;
	if (multi->timerStarted && multi->timerPeriodMs > 0 &&
	    nowMs + MULTITRANSPORT_TIMER_EARLY_JITTER_MS >= effectiveFireMs)
	{
		/* Periodic timer has expired or is within wakeup jitter; next automatic kernel tick is
		 * one period later unless multiple periods elapsed (e.g. device doze). */
		effectiveFireMs += multi->timerPeriodMs;
		if (nowMs >= effectiveFireMs)
			effectiveFireMs = 0;
	}

	const BOOL needArm =
	    !multi->timerStarted || effectiveFireMs == 0 ||
	    (desiredDeadline + MULTITRANSPORT_TIMER_PULL_SLACK_MS < effectiveFireMs) ||
	    (desiredDeadline > effectiveFireMs + MULTITRANSPORT_TIMER_RELAX_HYSTERESIS_MS);

	if (!needArm)
	{
		if (nowMs >= multi->timerDeadlineMs)
			multi->timerDeadlineMs = effectiveFireMs;
		return TRUE;
	}

	if (!multi->pollTimer)
		multi->pollTimer = CreateWaitableTimer(nullptr, FALSE, nullptr);
	if (!multi->pollTimer)
		return FALSE;

	LARGE_INTEGER due = WINPR_C_ARRAY_INIT;
	due.QuadPart = -(INT64)nextMs * 10000;
	if (!SetWaitableTimer(multi->pollTimer, &due, (LONG)nextMs, nullptr, nullptr, FALSE))
		return FALSE;
	multi->timerStarted = TRUE;
	multi->timerPeriodMs = nextMs;
	multi->timerDeadlineMs = desiredDeadline;
	return TRUE;
}

static void multitransport_recompute_phase_locked(rdpMultitransport* multi)
{
	WINPR_ASSERT(multi);
	if (multi->downgradedToTcp)
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_RECONNECTING_TCP;
		return;
	}
	if (multi->reconnectRequested)
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
		return;
	}
	if (multi->activeMask != 0)
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_ACTIVE;
		return;
	}
	if (multi->readyMask != 0)
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_WAITING_SOFT_SYNC;
		return;
	}
	if (multi->requestedMask != 0)
	{
		multi->phase = FREERDP_TRANSPORT_PHASE_NEGOTIATING;
		return;
	}
	multi->phase = FREERDP_TRANSPORT_PHASE_TCP;
}

static void multitransport_clear_static_vc_queue_locked(rdpMultitransport* multi)
{
	WINPR_ASSERT(multi);
	while (multi->staticVcHead)
	{
		multitransportStaticVcFrame* frame = multi->staticVcHead;
		multi->staticVcHead = frame->next;
		free(frame);
	}
	multi->staticVcTail = nullptr;
	multi->staticVcQueuedFrames = 0;
	multi->staticVcQueuedBytes = 0;
	if (multi->staticVcEvent)
		(void)ResetEvent(multi->staticVcEvent);
}

static void multitransport_force_tcp_reconnect_locked(rdpMultitransport* multi)
{
	if (!multi)
		return;
	if (multi->downgradedToTcp)
		return;
	multi->downgradedToTcp = TRUE;
	multi->reconnectRequested = TRUE;
	multi->phase = FREERDP_TRANSPORT_PHASE_RECONNECTING_TCP;
	multi->activeMask = 0;
	multi->softSyncMask = 0;
	multi->readyMask = 0;
	multi->requestedMask = 0;
	multi->activeRouteCount = 0;
	multi->pendingRouteCount = 0;
	multi->softSyncResponsePending = FALSE;
	multi->multitransportEnabled = FALSE;

	if (multi->rdp)
	{
		if (multi->rdp->settings)
		{
			if (!freerdp_settings_set_bool(multi->rdp->settings, FreeRDP_SupportMultitransport,
			                               FALSE) ||
			    !freerdp_settings_set_uint32(multi->rdp->settings, FreeRDP_MultitransportFlags, 0))
				WLog_WARN(TAG, "failed to clear multitransport settings on active rdpSettings");
		}
		if (multi->rdp->originalSettings)
		{
			if (!freerdp_settings_set_bool(multi->rdp->originalSettings,
			                               FreeRDP_SupportMultitransport, FALSE) ||
			    !freerdp_settings_set_uint32(multi->rdp->originalSettings,
			                                 FreeRDP_MultitransportFlags, 0))
				WLog_WARN(TAG, "failed to clear multitransport settings on originalSettings");
		}
	}

	if (multi->reliable.tunnel)
	{
		rdpudp_tunnel_abort(multi->reliable.tunnel);
		rdpudp_tunnel_snapshot(multi->reliable.tunnel, &multi->reliable.lastSnapshot);
	}
	if (multi->lossy.tunnel)
	{
		rdpudp_tunnel_abort(multi->lossy.tunnel);
		rdpudp_tunnel_snapshot(multi->lossy.tunnel, &multi->lossy.lastSnapshot);
	}
	multitransport_cancel_timer_locked(multi);
	if (multi->staticVcEvent)
		(void)SetEvent(multi->staticVcEvent);
	WLog_WARN(TAG, "active RDP-UDP failed; reconnecting the same FreeRDP instance with TCP only");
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
	wStream* s = Stream_StaticConstInit(&buffer, data + 1, length - 1);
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

	BOOL sendAbort = FALSE;
	rdpUdpTunnel* failedTunnel = nullptr;

	EnterCriticalSection(&multi->lock);
	if (multi->rdp && multi->rdp->settings)
	{
		multi->selectedProtocol =
		    freerdp_settings_get_uint32(multi->rdp->settings, FreeRDP_SelectedProtocol);
		multi->multitransportEnabled =
		    freerdp_settings_get_bool(multi->rdp->settings, FreeRDP_SupportMultitransport);
	}

	rdpMultitransportTunnel* slot = multitransport_slot_for_protocol(multi, reqProto);
	if (!slot || slot->tunnel || multi->downgradedToTcp || !multi->multitransportEnabled)
	{
		sendAbort = TRUE;
	}
	else
	{
		ZeroMemory(slot, sizeof(*slot));
		slot->requestId = reqId;
		slot->requestedProtocol = reqProto;
		slot->tunnel = rdpudp_tunnel_begin(multi->rdp, reqId, reqProto, cookie);
		if (!slot->tunnel || !multitransport_update_timer_locked(multi))
		{
			if (slot->tunnel)
				rdpudp_tunnel_snapshot(slot->tunnel, &slot->lastSnapshot);
			failedTunnel = slot->tunnel;
			slot->tunnel = nullptr;
			slot->abortSent = TRUE;
			slot->failureRecorded = TRUE;
			multi->failureStage = failedTunnel ? rdpudp_tunnel_stats(failedTunnel)->failureStage
			                                   : RDPUDP_CLIENT_FAILURE_RESOURCE;
			(void)multitransport_update_timer_locked(multi);
			multitransport_recompute_phase_locked(multi);
			sendAbort = TRUE;
		}
		else
		{
			rdpudp_tunnel_snapshot(slot->tunnel, &slot->lastSnapshot);
			multi->requestedMask |= reqProto == INITIATE_REQUEST_PROTOCOL_UDPFECL
			                            ? FREERDP_UDP_MASK_LOSSY
			                            : FREERDP_UDP_MASK_RELIABLE;
			multitransport_recompute_phase_locked(multi);
			WLog_INFO(TAG, "started asynchronous RDP-UDP request id=%" PRIu32 " protocol=0x%04" PRIx16,
			          reqId, reqProto);
		}
	}
	LeaveCriticalSection(&multi->lock);

	rdpudp_tunnel_free(failedTunnel);

	if (sendAbort)
		return multitransport_client_send_response(multi, reqId, E_ABORT) ? STATE_RUN_SUCCESS
		                                                                  : STATE_RUN_FAILED;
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

/* Writes active multitransport event handles into handles[0..count-1].
 * Returns the number of handles required; if > count, nothing is written so callers never
 * silently drop event handles. */
size_t multitransport_get_event_handles(rdpMultitransport* multi, HANDLE* handles, size_t count)
{
	if (!multi || !handles)
		return 0;

	HANDLE local[4] = WINPR_C_ARRAY_INIT;
	size_t needed = 0;

	EnterCriticalSection(&multi->lock);
	const HANDLE reliable = rdpudp_tunnel_get_event(multi->reliable.tunnel);
	const HANDLE lossy = rdpudp_tunnel_get_event(multi->lossy.tunnel);
	if (reliable)
		local[needed++] = reliable;
	if (lossy)
		local[needed++] = lossy;
	if (multi->timerStarted && multi->pollTimer)
		local[needed++] = multi->pollTimer;
	if (multi->staticVcEvent)
		local[needed++] = multi->staticVcEvent;
	LeaveCriticalSection(&multi->lock);

	if (needed > count)
		return needed;

	for (size_t i = 0; i < needed; i++)
		handles[i] = local[i];
	return needed;
}

static void multitransport_dvc_batch_init(multitransportDvcBatch* batch)
{
	batch->items = batch->inlineItems;
	batch->count = 0;
	batch->capacity = MULTITRANSPORT_INLINE_DVC_BATCH;
}

static BOOL multitransport_dvc_batch_push(multitransportDvcBatch* batch, UINT32 tunnelType,
                                          wStream* stream)
{
	if (batch->count >= batch->capacity)
	{
		if (batch->capacity > SIZE_MAX / 2 / sizeof(multitransportDvcItem))
			return FALSE;
		const size_t newCap = batch->capacity * 2;
		multitransportDvcItem* next = nullptr;
		if (batch->items == batch->inlineItems)
		{
			next = (multitransportDvcItem*)malloc(newCap * sizeof(*next));
			if (!next)
				return FALSE;
			memcpy(next, batch->inlineItems, batch->count * sizeof(*next));
		}
		else
		{
			next = (multitransportDvcItem*)realloc(batch->items, newCap * sizeof(*next));
			if (!next)
				return FALSE;
		}
		batch->items = next;
		batch->capacity = newCap;
	}
	batch->items[batch->count].tunnelType = tunnelType;
	batch->items[batch->count].stream = stream;
	batch->count++;
	return TRUE;
}

static void multitransport_dvc_batch_release_from(multitransportDvcBatch* batch, size_t startIndex)
{
	for (size_t i = startIndex; i < batch->count; i++)
	{
		if (batch->items[i].stream)
			Stream_Release(batch->items[i].stream);
	}
	if (batch->items != batch->inlineItems)
		free(batch->items);
	batch->items = batch->inlineItems;
	batch->count = 0;
	batch->capacity = MULTITRANSPORT_INLINE_DVC_BATCH;
}

static void multitransport_autodetect_free_list(multitransportAutoDetectItem* head)
{
	while (head)
	{
		multitransportAutoDetectItem* next = head->next;
		free(head);
		head = next;
	}
}

/* Called with multi->lock held. Collects outbound responses, popped auto-detect subheaders,
 * popped active DVC frames, and any detached failed tunnel to free outside the lock. */
static BOOL multitransport_poll_slot_locked(rdpMultitransport* multi,
                                            rdpMultitransportTunnel* slot,
                                            multitransportPendingResponse* pendingRsp,
                                            multitransportAutoDetectItem** adHead,
                                            multitransportAutoDetectItem** adTail,
                                            multitransportDvcBatch* dvcBatch,
                                            rdpUdpTunnel** tunnelToFree)
{
	WINPR_ASSERT(multi);
	WINPR_ASSERT(slot);

	if (!slot->tunnel)
		return TRUE;

	const rdpUdpTunnelState before = rdpudp_tunnel_get_state(slot->tunnel);
	const BOOL pollOk = rdpudp_tunnel_poll(slot->tunnel);
	rdpudp_tunnel_snapshot(slot->tunnel, &slot->lastSnapshot);
	const rdpUdpTunnelState state = (rdpUdpTunnelState)slot->lastSnapshot.state;
	const UINT32 mask = multitransport_mask_from_snapshot(&slot->lastSnapshot);
	const UINT32 allSlotMask = multitransport_slot_all_mask(multi, slot);

	/* Collect any Auto-Detect subheader frames popped on this poll. */
	BYTE adBuf[256];
	size_t adLen = 0;
	while (rdpudp_tunnel_pop_autodetect(slot->tunnel, adBuf, sizeof(adBuf), &adLen))
	{
		if (adLen == 0)
			continue;
		multitransportAutoDetectItem* item =
		    (multitransportAutoDetectItem*)malloc(sizeof(*item) + adLen);
		if (item)
		{
			item->next = nullptr;
			item->transport = slot == &multi->lossy ? RDP_TRANSPORT_UDP_L : RDP_TRANSPORT_UDP_R;
			item->length = adLen;
			memcpy(item->data, adBuf, adLen);
			if (*adTail)
				(*adTail)->next = item;
			else
				*adHead = item;
			*adTail = item;
		}
	}

	if (state == RDPUDP_TUNNEL_STATE_READY && !slot->responseSent)
	{
		slot->responseSent = TRUE;
		if (slot == &multi->reliable)
			multi->requestedMask = (multi->requestedMask & ~allSlotMask) | mask;
		multi->readyMask = (multi->readyMask & ~allSlotMask) | mask;
		multitransport_recompute_phase_locked(multi);
		if (pendingRsp)
		{
			pendingRsp->valid = TRUE;
			pendingRsp->requestId = slot->requestId;
			pendingRsp->hr = 0;
		}
		WLog_INFO(TAG, "RDP-UDP tunnel ready id=%" PRIu32 " mask=0x%02" PRIx32, slot->requestId,
		          mask);
	}
	else if ((!pollOk || state == RDPUDP_TUNNEL_STATE_FAILED) && !slot->failureRecorded)
	{
		slot->failureRecorded = TRUE;
		const rdpUdpClientBootstrapResult* stats = rdpudp_tunnel_stats(slot->tunnel);
		multi->failureStage =
		    (slot->lastSnapshot.state == RDPUDP_TUNNEL_STATE_FAILED && stats && stats->failureStage)
		        ? stats->failureStage
		        : 103u;
		if (stats)
		{
			multi->tunnelHr = stats->tunnelHr;
			multi->socketError = stats->lastSocketError;
		}

		/* Only send E_ABORT if S_OK was NOT already sent for this requestId. */
		if (!slot->responseSent && !slot->abortSent)
		{
			slot->abortSent = TRUE;
			if (pendingRsp)
			{
				pendingRsp->valid = TRUE;
				pendingRsp->requestId = slot->requestId;
				pendingRsp->hr = E_ABORT;
			}
		}

		if ((multi->activeMask & allSlotMask) != 0 || before == RDPUDP_TUNNEL_STATE_ACTIVE)
		{
			multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
			multi->reconnectRequested = TRUE;
			return FALSE;
		}

		/* Pre-Soft-Sync failure: immediately detach, close, and free the failed tunnel while
		 * preserving slot->lastSnapshot diagnostics so its fd cannot spin the main loop. */
		multi->readyMask &= ~allSlotMask;
		multi->requestedMask &= ~allSlotMask;
		rdpudp_tunnel_abort(slot->tunnel);
		rdpudp_tunnel_snapshot(slot->tunnel, &slot->lastSnapshot);
		*tunnelToFree = slot->tunnel;
		slot->tunnel = nullptr;
		(void)multitransport_update_timer_locked(multi);
		multitransport_recompute_phase_locked(multi);
		return TRUE;
	}

	if (state == RDPUDP_TUNNEL_STATE_ACTIVE && slot->tunnel)
	{
		const UINT32 tunnelMask =
		    mask ? mask : multitransport_mask_from_protocol(slot->requestedProtocol, slot->tunnel);
		const UINT32 tunnelType = multitransport_tunnel_type_from_protocol(slot->requestedProtocol);
		wStream* s = nullptr;
		while ((s = rdpudp_tunnel_pop_stream(slot->tunnel)) != nullptr)
		{
			const size_t length = Stream_Length(s);
			if (length == 0)
			{
				Stream_Release(s);
				continue;
			}

			UINT32 channelId = 0;
			if (!multitransport_parse_dvc_data_id(Stream_ConstBuffer(s), length, &channelId) ||
			    multitransport_route_mask(multi->activeRoutes, multi->activeRouteCount,
			                              channelId) != tunnelMask)
			{
				Stream_Release(s);
				multi->failureStage = 101; /* invalid or misrouted UDP DVC PDU */
				multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
				multi->reconnectRequested = TRUE;
				return FALSE;
			}

			if (!multitransport_dvc_batch_push(dvcBatch, tunnelType, s))
			{
				Stream_Release(s);
				multi->failureStage = 102;
				multi->phase = FREERDP_TRANSPORT_PHASE_UDP_FAILED;
				multi->reconnectRequested = TRUE;
				return FALSE;
			}
		}
	}

	return TRUE;
}

int multitransport_check_fds(rdpMultitransport* multi)
{
	if (!multi)
		return 1;

	multitransportPendingResponse responses[2] = WINPR_C_ARRAY_INIT;
	rdpUdpTunnel* tunnelsToFree[2] = { nullptr, nullptr };
	multitransportAutoDetectItem* adHead = nullptr;
	multitransportAutoDetectItem* adTail = nullptr;
	multitransportDvcBatch dvcBatch;
	multitransport_dvc_batch_init(&dvcBatch);
	multitransportStaticVcFrame* staticVcList = nullptr;
	FreeRDP_MultitransportDvcCallbacks dvcCallbacks = WINPR_C_ARRAY_INIT;
	void* dvcCustom = nullptr;
	BOOL reconnect = FALSE;
	BOOL tcpError = FALSE;

	EnterCriticalSection(&multi->lock);
	if (multi->rdp && multi->rdp->settings)
	{
		multi->selectedProtocol =
		    freerdp_settings_get_uint32(multi->rdp->settings, FreeRDP_SelectedProtocol);
		multi->multitransportEnabled =
		    freerdp_settings_get_bool(multi->rdp->settings, FreeRDP_SupportMultitransport);
	}

	BOOL ok = multitransport_poll_slot_locked(multi, &multi->reliable, &responses[0], &adHead,
	                                          &adTail, &dvcBatch, &tunnelsToFree[0]);
	if (ok)
		ok = multitransport_poll_slot_locked(multi, &multi->lossy, &responses[1], &adHead, &adTail,
		                                     &dvcBatch, &tunnelsToFree[1]);

	if ((!ok || multi->reconnectRequested) && !multi->downgradedToTcp)
		multitransport_force_tcp_reconnect_locked(multi);
	else if (!multi->downgradedToTcp)
		(void)multitransport_update_timer_locked(multi);

	dvcCallbacks = multi->dvcCallbacks;
	dvcCustom = multi->dvcCustom;

	/* Drain any static-VC-over-DVC frames enqueued from drdynvc to deliver on the main loop. */
	staticVcList = multi->staticVcHead;
	multi->staticVcHead = nullptr;
	multi->staticVcTail = nullptr;
	multi->staticVcQueuedFrames = 0;
	multi->staticVcQueuedBytes = 0;
	if (multi->staticVcEvent)
		(void)ResetEvent(multi->staticVcEvent);

	reconnect = multi->reconnectRequested;
	LeaveCriticalSection(&multi->lock);

	/* Free detached failed pre-Soft-Sync tunnels outside multi->lock. */
	for (size_t i = 0; i < ARRAYSIZE(tunnelsToFree); i++)
		rdpudp_tunnel_free(tunnelsToFree[i]);

	/* Send pending Initiate Multitransport Responses on TCP without holding multi->lock. */
	for (size_t i = 0; i < ARRAYSIZE(responses); i++)
	{
		if (responses[i].valid && !reconnect)
		{
			if (!multitransport_client_send_response(multi, responses[i].requestId,
			                                         responses[i].hr))
			{
				tcpError = TRUE;
				break;
			}
		}
	}

	/* Dispatch Auto-Detect tunnel subheaders on the main loop without holding multi->lock. */
	if (!reconnect && !tcpError && multi->rdp && multi->rdp->autodetect)
	{
		for (multitransportAutoDetectItem* item = adHead; item; item = item->next)
		{
			wStream sbuf = WINPR_C_ARRAY_INIT;
			wStream* s = Stream_StaticConstInit(&sbuf, item->data, item->length);
			if (autodetect_recv_tunnel_request(multi->rdp->autodetect, item->transport, s) ==
			    STATE_RUN_FAILED)
				WLog_DBG(TAG, "autodetect_recv_tunnel_request returned STATE_RUN_FAILED");
		}
	}
	multitransport_autodetect_free_list(adHead);

	/* Deliver active UDP DVC frames directly to drdynvc (bypassing static-channel TCP reassembly). */
	if (!reconnect && !tcpError && dvcBatch.count > 0)
	{
		if (!dvcCallbacks.TunnelDataReceived)
		{
			EnterCriticalSection(&multi->lock);
			multi->failureStage = 102;
			multitransport_force_tcp_reconnect_locked(multi);
			reconnect = TRUE;
			LeaveCriticalSection(&multi->lock);
			multitransport_dvc_batch_release_from(&dvcBatch, 0);
		}
		else
		{
			size_t deliveredIndex = 0;
			for (; deliveredIndex < dvcBatch.count; deliveredIndex++)
			{
				wStream* stream = dvcBatch.items[deliveredIndex].stream;
				const UINT32 tunnelType = dvcBatch.items[deliveredIndex].tunnelType;
				dvcBatch.items[deliveredIndex].stream = nullptr;
				const size_t pduLen = Stream_Length(stream);
				if (multi->rdp && multi->rdp->autodetect &&
				    multi->rdp->autodetect->bandwidthMeasureStarted)
					multi->rdp->autodetect->bandwidthMeasureByteCount += (UINT32)pduLen;

				/* TunnelDataReceived takes ownership of stream and releases it. */
				const BOOL delivered =
				    dvcCallbacks.TunnelDataReceived(dvcCustom, tunnelType, stream);
				if (!delivered)
				{
					EnterCriticalSection(&multi->lock);
					multi->failureStage = 102;
					multitransport_force_tcp_reconnect_locked(multi);
					reconnect = TRUE;
					LeaveCriticalSection(&multi->lock);
					break;
				}
			}
			multitransport_dvc_batch_release_from(&dvcBatch, deliveredIndex);
		}
	}
	else
	{
		multitransport_dvc_batch_release_from(&dvcBatch, 0);
	}

	/* Deliver static-VC-over-DVC inbound frames strictly on the FreeRDP main event loop. */
	freerdp* instance =
	    (multi->rdp && multi->rdp->context) ? multi->rdp->context->instance : nullptr;
	while (staticVcList)
	{
		multitransportStaticVcFrame* frame = staticVcList;
		staticVcList = frame->next;
		if (!reconnect && !tcpError && instance && multi->rdp->mcs && frame->length > 0)
		{
			if (!freerdp_channels_data(instance, frame->staticChannelId, frame->data, frame->length,
			                           CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST, frame->length))
			{
				WLog_DBG(TAG,
				         "static VC %" PRIu16 " did not accept %" PRIuz " tunneled bytes",
				         frame->staticChannelId, frame->length);
			}
		}
		free(frame);
	}

	/* If sync drdynvc enqueued additional static-VC frames during TunnelDataReceived above,
	 * drain them on this same main-loop pass. */
	if (!reconnect && !tcpError)
	{
		EnterCriticalSection(&multi->lock);
		staticVcList = multi->staticVcHead;
		multi->staticVcHead = nullptr;
		multi->staticVcTail = nullptr;
		multi->staticVcQueuedFrames = 0;
		multi->staticVcQueuedBytes = 0;
		if (multi->staticVcEvent)
			(void)ResetEvent(multi->staticVcEvent);
		LeaveCriticalSection(&multi->lock);

		while (staticVcList)
		{
			multitransportStaticVcFrame* frame = staticVcList;
			staticVcList = frame->next;
			if (instance && multi->rdp->mcs && frame->length > 0)
			{
				if (!freerdp_channels_data(instance, frame->staticChannelId, frame->data,
				                           frame->length, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST,
				                           frame->length))
					WLog_DBG(TAG, "static VC %" PRIu16 " did not accept %" PRIuz " tunneled bytes",
					         frame->staticChannelId, frame->length);
			}
			free(frame);
		}
	}

	return (reconnect || tcpError) ? -1 : 1;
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
	UINT32 seenTunnelBits = 0;
	UINT32 seenChannels[MULTITRANSPORT_MAX_DVC_ROUTES] = { 0 };
	size_t seenChannelCount = 0;

	for (size_t listIndex = 0; listIndex < count; listIndex++)
	{
		const MultitransportSoftSyncList* list = &lists[listIndex];
		UINT32 tunnelBit = 0;
		UINT32 mask = 0;
		if (list->tunnelType == TUNNELTYPE_UDPFECR)
		{
			tunnelBit = 0x01u;
			mask = multi->readyMask & (FREERDP_UDP_MASK_RELIABLE | FREERDP_UDP_MASK_UDP2);
		}
		else if (list->tunnelType == TUNNELTYPE_UDPFECL)
		{
			tunnelBit = 0x02u;
			mask = multi->readyMask & FREERDP_UDP_MASK_LOSSY;
		}
		else
			goto fail;

		/* Reject duplicate tunnelType across Soft-Sync channel lists. */
		if ((seenTunnelBits & tunnelBit) != 0)
			goto fail;
		seenTunnelBits |= tunnelBit;

		if (list->channelCount > MULTITRANSPORT_MAX_DVC_ROUTES ||
		    (list->channelCount > 0 && !list->channelIds))
			goto fail;

		/* Strictly validate all channel IDs for duplicates even when the tunnel is not ready. */
		for (size_t idIndex = 0; idIndex < list->channelCount; idIndex++)
		{
			const UINT32 channelId = list->channelIds[idIndex];
			for (size_t prev = 0; prev < seenChannelCount; prev++)
			{
				if (seenChannels[prev] == channelId)
					goto fail;
			}
			if (seenChannelCount >= ARRAYSIZE(seenChannels))
				goto fail;
			seenChannels[seenChannelCount++] = channelId;
		}

		/* Do not accept non-ready tunnels or empty ready tunnel lists (channelCount == 0). */
		if (mask == 0 || list->channelCount == 0)
			continue;

		if (usedTunnels >= acceptedCapacity || !acceptedTunnelTypes)
			goto fail;
		acceptedTunnelTypes[usedTunnels++] = list->tunnelType;
		for (size_t idIndex = 0; idIndex < list->channelCount; idIndex++)
		{
			const UINT32 channelId = list->channelIds[idIndex];
			if (multi->pendingRouteCount >= MULTITRANSPORT_MAX_DVC_ROUTES)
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

	/* Verify every tunnel referenced by pendingRoutes is still READY/ACTIVE. */
	UINT32 liveReadyMask = 0;
	if (multi->reliable.tunnel)
	{
		const rdpUdpTunnelState st = rdpudp_tunnel_get_state(multi->reliable.tunnel);
		if (st == RDPUDP_TUNNEL_STATE_READY || st == RDPUDP_TUNNEL_STATE_ACTIVE)
			liveReadyMask |= multitransport_mask_from_protocol(INITIATE_REQUEST_PROTOCOL_UDPFECR,
			                                                   multi->reliable.tunnel);
	}
	if (multi->lossy.tunnel)
	{
		const rdpUdpTunnelState st = rdpudp_tunnel_get_state(multi->lossy.tunnel);
		if (st == RDPUDP_TUNNEL_STATE_READY || st == RDPUDP_TUNNEL_STATE_ACTIVE)
			liveReadyMask |= FREERDP_UDP_MASK_LOSSY;
	}

	UINT32 neededMask = 0;
	for (size_t index = 0; index < multi->pendingRouteCount; index++)
		neededMask |= multi->pendingRoutes[index].tunnelMask;

	if ((neededMask & ~liveReadyMask) != 0)
	{
		/* Soft-Sync response was already written on TCP promising a tunnel that died before
		 * completion: trigger once-per-session TCP-only downgrade instead of silent reroute. */
		multi->pendingRouteCount = 0;
		multi->softSyncResponsePending = FALSE;
		multi->failureStage = 103;
		multitransport_force_tcp_reconnect_locked(multi);
		LeaveCriticalSection(&multi->lock);
		return;
	}

	memcpy(multi->activeRoutes, multi->pendingRoutes,
	       multi->pendingRouteCount * sizeof(multi->pendingRoutes[0]));
	multi->activeRouteCount = multi->pendingRouteCount;
	multi->pendingRouteCount = 0;
	multi->softSyncResponsePending = FALSE;
	multi->activeMask = neededMask;
	multi->softSyncMask = multi->activeMask;
	if ((multi->activeMask & (FREERDP_UDP_MASK_RELIABLE | FREERDP_UDP_MASK_UDP2)) != 0)
	{
		rdpudp_tunnel_set_active(multi->reliable.tunnel);
		rdpudp_tunnel_snapshot(multi->reliable.tunnel, &multi->reliable.lastSnapshot);
	}
	if ((multi->activeMask & FREERDP_UDP_MASK_LOSSY) != 0)
	{
		rdpudp_tunnel_set_active(multi->lossy.tunnel);
		rdpudp_tunnel_snapshot(multi->lossy.tunnel, &multi->lossy.lastSnapshot);
	}
	(void)multitransport_update_timer_locked(multi);
	multitransport_recompute_phase_locked(multi);
	LeaveCriticalSection(&multi->lock);
}

UINT32 multitransport_resolve_dvc_route(rdpMultitransport* multi, UINT32 channelId,
                                        size_t* maxPduSize)
{
	if (maxPduSize)
		*maxPduSize = CHANNEL_CHUNK_LENGTH;
	if (!multi)
		return 0;

	EnterCriticalSection(&multi->lock);
	const UINT32 mask =
	    multitransport_route_mask(multi->activeRoutes, multi->activeRouteCount, channelId);
	if (mask != 0 && maxPduSize)
	{
		if ((mask & FREERDP_UDP_MASK_LOSSY) != 0 && multi->lossy.tunnel)
			*maxPduSize = rdpudp_tunnel_max_dvc_pdu_size(multi->lossy.tunnel);
		else if (multi->reliable.tunnel)
			*maxPduSize = rdpudp_tunnel_max_dvc_pdu_size(multi->reliable.tunnel);
	}
	LeaveCriticalSection(&multi->lock);
	return mask;
}

static BOOL multitransport_send_on_mask_locked(rdpMultitransport* multi, UINT32 mask,
                                               const BYTE* data, size_t length)
{
	rdpMultitransportTunnel* slot =
	    (mask & FREERDP_UDP_MASK_LOSSY) != 0 ? &multi->lossy : &multi->reliable;
	rdpUdpTunnel* tunnel = slot->tunnel;
	const BOOL ok = tunnel != nullptr &&
	                rdpudp_tunnel_get_state(tunnel) == RDPUDP_TUNNEL_STATE_ACTIVE &&
	                rdpudp_tunnel_write_data(tunnel, data, length);
	if (tunnel)
		rdpudp_tunnel_snapshot(tunnel, &slot->lastSnapshot);
	if (!ok)
	{
		if (tunnel)
		{
			rdpudp_tunnel_mark_failed(tunnel, 104);
			rdpudp_tunnel_snapshot(tunnel, &slot->lastSnapshot);
		}
		multi->failureStage = 104; /* active tunnel write failed */
		multitransport_force_tcp_reconnect_locked(multi);
	}
	else
	{
		(void)multitransport_update_timer_locked(multi);
	}
	return ok;
}

BOOL multitransport_send_dvc_data_pinned(rdpMultitransport* multi, UINT32 tunnelMask,
                                         const BYTE* data, size_t length)
{
	if (!multi || tunnelMask == 0 || !data || length == 0)
		return FALSE;

	EnterCriticalSection(&multi->lock);
	const BOOL ok = multitransport_send_on_mask_locked(multi, tunnelMask, data, length);
	LeaveCriticalSection(&multi->lock);
	return ok;
}

BOOL multitransport_enqueue_static_vc_data(rdpMultitransport* multi, UINT16 staticChannelId,
                                           const BYTE* data, size_t length)
{
	if (!multi || (!data && length > 0))
		return FALSE;
	if (length == 0)
		return TRUE;

	EnterCriticalSection(&multi->lock);
	if (multi->staticVcQueuedFrames >= MULTITRANSPORT_MAX_STATIC_VC_FRAMES ||
	    length > MULTITRANSPORT_MAX_STATIC_VC_BYTES - multi->staticVcQueuedBytes)
	{
		LeaveCriticalSection(&multi->lock);
		WLog_WARN(TAG, "static VC delivery queue full for channel %" PRIu16 " (%" PRIuz " bytes)",
		          staticChannelId, length);
		return FALSE;
	}

	multitransportStaticVcFrame* frame =
	    (multitransportStaticVcFrame*)malloc(sizeof(*frame) + length);
	if (!frame)
	{
		LeaveCriticalSection(&multi->lock);
		return FALSE;
	}
	frame->next = nullptr;
	frame->staticChannelId = staticChannelId;
	frame->length = length;
	memcpy(frame->data, data, length);

	if (multi->staticVcTail)
		multi->staticVcTail->next = frame;
	else
		multi->staticVcHead = frame;
	multi->staticVcTail = frame;
	multi->staticVcQueuedFrames++;
	multi->staticVcQueuedBytes += length;
	if (multi->staticVcEvent)
		(void)SetEvent(multi->staticVcEvent);
	LeaveCriticalSection(&multi->lock);
	return TRUE;
}

void multitransport_sync_settings(rdpMultitransport* multi, const rdpSettings* settings)
{
	if (!multi || !settings)
		return;
	EnterCriticalSection(&multi->lock);
	multi->selectedProtocol = freerdp_settings_get_uint32(settings, FreeRDP_SelectedProtocol);
	multi->multitransportEnabled =
	    freerdp_settings_get_bool(settings, FreeRDP_SupportMultitransport);
	LeaveCriticalSection(&multi->lock);
}

BOOL multitransport_send_autodetect_response(rdpMultitransport* multi, const BYTE* data,
                                             size_t length)
{
	if (!multi || !data || length == 0)
		return FALSE;

	BOOL ok = FALSE;
	EnterCriticalSection(&multi->lock);
	if (multi->reliable.tunnel)
	{
		const rdpUdpTunnelState st = rdpudp_tunnel_get_state(multi->reliable.tunnel);
		if (st == RDPUDP_TUNNEL_STATE_READY || st == RDPUDP_TUNNEL_STATE_ACTIVE)
		{
			ok = rdpudp_tunnel_write_subheader(multi->reliable.tunnel, data, length);
			if (ok)
				(void)multitransport_update_timer_locked(multi);
		}
	}
	LeaveCriticalSection(&multi->lock);
	return ok;
}

BOOL multitransport_ended_connection(const rdpMultitransport* multi)
{
	if (!multi)
		return FALSE;
	rdpMultitransport* mutableMulti = (rdpMultitransport*)multi;
	EnterCriticalSection(&mutableMulti->lock);
	const BOOL ended = multi->reconnectRequested;
	LeaveCriticalSection(&mutableMulti->lock);
	return ended;
}

void multitransport_reset(rdpMultitransport* multi)
{
	if (!multi)
		return;
	rdpUdpTunnel* reliableTunnel = nullptr;
	rdpUdpTunnel* lossyTunnel = nullptr;

	EnterCriticalSection(&multi->lock);
	multitransport_cancel_timer_locked(multi);
	reliableTunnel = multi->reliable.tunnel;
	lossyTunnel = multi->lossy.tunnel;
	ZeroMemory(&multi->reliable, sizeof(multi->reliable));
	ZeroMemory(&multi->lossy, sizeof(multi->lossy));
	multitransport_clear_static_vc_queue_locked(multi);
	multi->phase = FREERDP_TRANSPORT_PHASE_TCP;
	multi->requestedMask = 0;
	multi->readyMask = 0;
	multi->activeMask = 0;
	multi->softSyncMask = 0;
	multi->softSyncResponsePending = FALSE;
	multi->reconnectRequested = FALSE;
	multi->pendingRouteCount = 0;
	multi->activeRouteCount = 0;
	LeaveCriticalSection(&multi->lock);

	rdpudp_tunnel_free(reliableTunnel);
	rdpudp_tunnel_free(lossyTunnel);
}

BOOL freerdp_multitransport_set_dvc_callbacks(rdpContext* context,
                                              const FreeRDP_MultitransportDvcCallbacks* callbacks,
                                              void* custom)
{
	if (!context || !context->rdp || !context->rdp->multitransport)
		return FALSE;

	rdpMultitransport* multi = context->rdp->multitransport;
	EnterCriticalSection(&multi->lock);
	if (callbacks)
	{
		multi->dvcCallbacks = *callbacks;
		/* All UDP delivery runs strictly on the FreeRDP main event loop (no tunnel thread). */
		multi->dvcCallbacks.DataOnTunnelThread = FALSE;
		multi->dvcCustom = custom;
	}
	else
	{
		ZeroMemory(&multi->dvcCallbacks, sizeof(multi->dvcCallbacks));
		multi->dvcCustom = nullptr;
	}
	LeaveCriticalSection(&multi->lock);
	return TRUE;
}

FreeRDP_MultitransportTunnelState freerdp_multitransport_get_tunnel_state(rdpContext* context,
                                                                          UINT32 tunnelType)
{
	if (!context || !context->rdp || !context->rdp->multitransport)
		return FREERDP_MULTITRANSPORT_TUNNEL_NONE;

	rdpMultitransport* multi = context->rdp->multitransport;
	FreeRDP_MultitransportTunnelState result = FREERDP_MULTITRANSPORT_TUNNEL_NONE;
	EnterCriticalSection(&multi->lock);
	rdpMultitransportTunnel* slot = multitransport_slot_for_tunnel_type(multi, tunnelType);
	if (slot && slot->tunnel)
	{
		switch (rdpudp_tunnel_get_state(slot->tunnel))
		{
			case RDPUDP_TUNNEL_STATE_SYN_SENT:
			case RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE:
			case RDPUDP_TUNNEL_STATE_RDPEMT_CREATE:
				result = FREERDP_MULTITRANSPORT_TUNNEL_PENDING;
				break;
			case RDPUDP_TUNNEL_STATE_READY:
			case RDPUDP_TUNNEL_STATE_ACTIVE:
				result = FREERDP_MULTITRANSPORT_TUNNEL_READY;
				break;
			default:
				result = FREERDP_MULTITRANSPORT_TUNNEL_NONE;
				break;
		}
	}
	LeaveCriticalSection(&multi->lock);
	return result;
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
	rdpMultitransport* mutableMulti = (rdpMultitransport*)multi;
	EnterCriticalSection(&mutableMulti->lock);
	values[1] = multi->phase;
	values[2] = multi->requestedMask;
	values[3] = multi->readyMask;
	values[4] = multi->activeMask;
	values[5] = multi->softSyncMask;
	values[6] = (multi->downgradedToTcp ? 1 : 0) | (multi->reconnectRequested ? 2 : 0);
	values[7] = multi->selectedProtocol;
	values[8] = (INT64)multi->activeRouteCount;
	values[9] = multi->failureStage;
	values[10] = (UINT32)multi->tunnelHr;
	values[11] = multi->socketError;
	multitransport_write_tunnel_snapshot(&values[12], &multi->reliable);
	multitransport_write_tunnel_snapshot(&values[24], &multi->lossy);
	LeaveCriticalSection(&mutableMulti->lock);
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
	multi->selectedProtocol = freerdp_settings_get_uint32(settings, FreeRDP_SelectedProtocol);
	multi->multitransportEnabled =
	    freerdp_settings_get_bool(settings, FreeRDP_SupportMultitransport);
	multi->staticVcEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);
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
		if (!CancelWaitableTimer(multitransport->pollTimer))
			WLog_DBG(TAG, "CancelWaitableTimer failed during free");
		(void)CloseHandle(multitransport->pollTimer);
	}
	rdpudp_tunnel_free(multitransport->reliable.tunnel);
	rdpudp_tunnel_free(multitransport->lossy.tunnel);
	multitransport_clear_static_vc_queue_locked(multitransport);
	if (multitransport->staticVcEvent)
		(void)CloseHandle(multitransport->staticVcEvent);
	if (multitransport->lockInitialized)
		DeleteCriticalSection(&multitransport->lock);
	free(multitransport);
}

/* Deterministic unit test covering Soft-Sync strict parsing, dual-tunnel state,
 * handle-count boundary, static-VC queue, and once-per-session originalSettings downgrade. */
BOOL multitransport_test_soft_sync_and_state(void)
{
	BOOL ok = TRUE;
	rdpSettings* settings = freerdp_settings_new(0);
	rdpSettings* origSettings = freerdp_settings_new(0);
	if (!settings || !origSettings)
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}
	if (!freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransport, TRUE) ||
	    !freerdp_settings_set_uint32(settings, FreeRDP_MultitransportFlags,
	                                 TRANSPORT_TYPE_UDP_FECR | SOFTSYNC_TCP_TO_UDP) ||
	    !freerdp_settings_set_uint32(settings, FreeRDP_SelectedProtocol, PROTOCOL_HYBRID) ||
	    !freerdp_settings_set_bool(origSettings, FreeRDP_SupportMultitransport, TRUE) ||
	    !freerdp_settings_set_uint32(origSettings, FreeRDP_MultitransportFlags,
	                                 TRANSPORT_TYPE_UDP_FECR | SOFTSYNC_TCP_TO_UDP))
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}

	rdpRdp fakeRdp = WINPR_C_ARRAY_INIT;
	fakeRdp.settings = settings;
	fakeRdp.originalSettings = origSettings;

	rdpMultitransport* multi = multitransport_new(&fakeRdp, 0);
	if (!multi)
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}

	/* 1. Reject duplicate tunnelType across lists. */
	multi->readyMask = FREERDP_UDP_MASK_UDP2;
	const UINT32 idsA[1] = { 10 };
	const UINT32 idsB[1] = { 11 };
	const MultitransportSoftSyncList dupTunnel[2] = {
		{ .tunnelType = TUNNELTYPE_UDPFECR, .channelIds = idsA, .channelCount = 1 },
		{ .tunnelType = TUNNELTYPE_UDPFECR, .channelIds = idsB, .channelCount = 1 }
	};
	UINT32 accepted[2] = { 0 };
	size_t acceptedCount = 0;
	if (multitransport_prepare_soft_sync(multi, dupTunnel, 2, accepted, 2, &acceptedCount))
		ok = FALSE;

	/* 2. Reject duplicate channelId even when one tunnel (UDP-L) is NOT ready. */
	const MultitransportSoftSyncList dupAcrossNotReady[2] = {
		{ .tunnelType = TUNNELTYPE_UDPFECR, .channelIds = idsA, .channelCount = 1 },
		{ .tunnelType = TUNNELTYPE_UDPFECL, .channelIds = idsA, .channelCount = 1 }
	};
	if (multitransport_prepare_soft_sync(multi, dupAcrossNotReady, 2, accepted, 2, &acceptedCount))
		ok = FALSE;

	/* 3. Empty ready tunnel list (channelCount == 0) must NOT be accepted. */
	const MultitransportSoftSyncList emptyList[1] = {
		{ .tunnelType = TUNNELTYPE_UDPFECR, .channelIds = nullptr, .channelCount = 0 }
	};
	if (!multitransport_prepare_soft_sync(multi, emptyList, 1, accepted, 2, &acceptedCount) ||
	    acceptedCount != 0)
		ok = FALSE;
	multitransport_soft_sync_response_complete(multi, FALSE);

	/* 4. Valid list accepted, then tunnel disappears before WRITE_COMPLETE -> forces TCP downgrade. */
	const MultitransportSoftSyncList validList[1] = {
		{ .tunnelType = TUNNELTYPE_UDPFECR, .channelIds = idsA, .channelCount = 1 }
	};
	if (!multitransport_prepare_soft_sync(multi, validList, 1, accepted, 2, &acceptedCount) ||
	    acceptedCount != 1 || accepted[0] != TUNNELTYPE_UDPFECR)
		ok = FALSE;
	/* multi->reliable.tunnel is nullptr (died before WRITE_COMPLETE) */
	multitransport_soft_sync_response_complete(multi, TRUE);
	if (!multi->downgradedToTcp || !multi->reconnectRequested ||
	    multi->phase != FREERDP_TRANSPORT_PHASE_RECONNECTING_TCP || multi->activeMask != 0)
		ok = FALSE;

	/* 5. Verify BOTH settings and originalSettings had multitransport cleared. */
	if (freerdp_settings_get_bool(settings, FreeRDP_SupportMultitransport) ||
	    freerdp_settings_get_uint32(settings, FreeRDP_MultitransportFlags) != 0 ||
	    freerdp_settings_get_bool(origSettings, FreeRDP_SupportMultitransport) ||
	    freerdp_settings_get_uint32(origSettings, FreeRDP_MultitransportFlags) != 0)
		ok = FALSE;

	/* 6. Dual-tunnel phase preservation: activeMask != 0 stays ACTIVE when lossy requests/fails. */
	multi->downgradedToTcp = FALSE;
	multi->reconnectRequested = FALSE;
	multi->activeMask = FREERDP_UDP_MASK_UDP2;
	multi->readyMask = FREERDP_UDP_MASK_UDP2;
	multi->requestedMask = FREERDP_UDP_MASK_UDP2 | FREERDP_UDP_MASK_LOSSY;
	multitransport_recompute_phase_locked(multi);
	if (multi->phase != FREERDP_TRANSPORT_PHASE_ACTIVE)
		ok = FALSE;
	multi->requestedMask &= ~FREERDP_UDP_MASK_LOSSY;
	multitransport_recompute_phase_locked(multi);
	if (multi->phase != FREERDP_TRANSPORT_PHASE_ACTIVE)
		ok = FALSE;

	/* 7. Handle array too small returns needed > count without dropping handles. */
	HANDLE tiny[1] = { nullptr };
	if (multi->staticVcEvent)
	{
		if (multitransport_get_event_handles(multi, tiny, 0) != 1)
			ok = FALSE;
		if (multitransport_get_event_handles(multi, tiny, 1) != 1 || tiny[0] != multi->staticVcEvent)
			ok = FALSE;
	}

	/* 8. Static VC main-loop queue enqueues cleanly and signals event. */
	const BYTE payload[4] = { 1, 2, 3, 4 };
	if (!multitransport_enqueue_static_vc_data(multi, 1005u, payload, sizeof(payload)) ||
	    multi->staticVcQueuedFrames != 1 || multi->staticVcQueuedBytes != sizeof(payload))
		ok = FALSE;

	/* 9. Snapshot reports cached selectedProtocol without touching rdp->settings. */
	fakeRdp.settings = nullptr;
	INT64 snap[FREERDP_TRANSPORT_SNAPSHOT_FIELDS] = { 0 };
	multitransport_get_snapshot(multi, snap);
	if (snap[0] != FREERDP_TRANSPORT_SNAPSHOT_VERSION || snap[7] != PROTOCOL_HYBRID)
		ok = FALSE;

	fakeRdp.settings = settings;
	multitransport_free(multi);
	freerdp_settings_free(settings);
	freerdp_settings_free(origSettings);
	return ok;
}

typedef struct
{
	size_t receivedCount;
	size_t failOnIndex;
	BOOL payloadMismatch;
} MultitransportTestDvcSink;

static BOOL multitransport_test_dvc_recv(void* custom, UINT32 tunnelType, wStream* s)
{
	MultitransportTestDvcSink* sink = (MultitransportTestDvcSink*)custom;
	if (!sink || !s)
	{
		if (s)
			Stream_Release(s);
		return FALSE;
	}
	const size_t idx = sink->receivedCount;
	if (tunnelType != TUNNELTYPE_UDPFECR || Stream_GetPosition(s) != 0 || Stream_Length(s) != 3u)
		sink->payloadMismatch = TRUE;
	else
	{
		const BYTE* buf = Stream_ConstBuffer(s);
		if (buf[0] != (BYTE)(DATA_PDU << 4) || buf[1] != 7u || buf[2] != (BYTE)(idx & 0xFFu))
			sink->payloadMismatch = TRUE;
	}
	sink->receivedCount++;
	Stream_Release(s);
	return idx != sink->failOnIndex;
}

BOOL multitransport_test_adaptive_timer_and_delivery(void)
{
	BOOL ok = TRUE;
	rdpSettings* settings = freerdp_settings_new(0);
	rdpSettings* origSettings = freerdp_settings_new(0);
	if (!settings || !origSettings)
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}
	if (!freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransport, TRUE) ||
	    !freerdp_settings_set_uint32(settings, FreeRDP_MultitransportFlags,
	                                 TRANSPORT_TYPE_UDP_FECR | SOFTSYNC_TCP_TO_UDP) ||
	    !freerdp_settings_set_bool(origSettings, FreeRDP_SupportMultitransport, TRUE))
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}

	rdpRdp fakeRdp = WINPR_C_ARRAY_INIT;
	fakeRdp.settings = settings;
	fakeRdp.originalSettings = origSettings;
	rdpMultitransport* multi = multitransport_new(&fakeRdp, 0);
	if (!multi)
	{
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}

	const UINT64 now = GetTickCount64();
	rdpUdpTunnel* tunnel =
	    rdpudp_test_mock_tunnel_new(INITIATE_REQUEST_PROTOCOL_UDPFECR, 0x0101u,
	                                RDPUDP_TUNNEL_STATE_SYN_SENT, now);
	if (!tunnel)
	{
		multitransport_free(multi);
		freerdp_settings_free(settings);
		freerdp_settings_free(origSettings);
		return FALSE;
	}
	multi->reliable.tunnel = tunnel;
	multi->reliable.requestedProtocol = INITIATE_REQUEST_PROTOCOL_UDPFECR;
	multi->reliable.responseSent = TRUE;

	/* 1. Handshake phase arms pollTimer at fast 25 ms cadence. */
	EnterCriticalSection(&multi->lock);
	if (!multitransport_update_timer_locked(multi) || !multi->timerStarted ||
	    multi->timerPeriodMs != MULTITRANSPORT_POLL_INTERVAL_MS)
		ok = FALSE;

	/* 2. Active quiescent tunnel relaxes timer out of 40 Hz to ~8000 ms keepalive cadence. */
	const UINT64 activeNow = GetTickCount64();
	rdpudp_test_mock_tunnel_set_state(tunnel, RDPUDP_TUNNEL_STATE_ACTIVE, activeNow);
	if (!multitransport_update_timer_locked(multi) || !multi->timerStarted ||
	    multi->timerPeriodMs < 7500u || multi->timerPeriodMs > MULTITRANSPORT_MAX_POLL_INTERVAL_MS)
		ok = FALSE;

	/* 3. Pending unacked TX pulls timer immediately down to UDP2 250 ms RTO. */
	rdpudp_test_mock_tunnel_set_pending_tx(tunnel, TRUE, GetTickCount64());
	if (!multitransport_update_timer_locked(multi) || !multi->timerStarted ||
	    multi->timerPeriodMs < 200u || multi->timerPeriodMs > 250u)
		ok = FALSE;

	/* 4. Clearing pending TX relaxes back to ~8000 ms idle cadence. */
	rdpudp_test_mock_tunnel_set_pending_tx(tunnel, FALSE, 0);
	if (!multitransport_update_timer_locked(multi) || !multi->timerStarted ||
	    multi->timerPeriodMs < 7500u)
		ok = FALSE;
	LeaveCriticalSection(&multi->lock);

	/* 5. Zero-copy DVC delivery burst (>32 inline slots -> exercises heap batch growth). */
	MultitransportTestDvcSink sink = { .receivedCount = 0,
		                               .failOnIndex = SIZE_MAX,
		                               .payloadMismatch = FALSE };
	multi->dvcCallbacks.TunnelDataReceived = multitransport_test_dvc_recv;
	multi->dvcCustom = &sink;
	multi->readyMask = FREERDP_UDP_MASK_UDP2;
	multi->activeMask = FREERDP_UDP_MASK_UDP2;
	multi->activeRoutes[0] =
	    (rdpMultitransportRoute){ .channelId = 7u, .tunnelMask = FREERDP_UDP_MASK_UDP2 };
	multi->activeRouteCount = 1;

	const size_t burstCount = MULTITRANSPORT_INLINE_DVC_BATCH + 8u;
	for (size_t i = 0; i < burstCount && ok; i++)
	{
		const BYTE pdu[3] = { (BYTE)(DATA_PDU << 4), 7u, (BYTE)(i & 0xFFu) };
		if (!rdpudp_test_mock_tunnel_push_rx(tunnel, pdu, sizeof(pdu)))
			ok = FALSE;
	}
	if (ok && (multitransport_check_fds(multi) != 1 || sink.receivedCount != burstCount ||
	           sink.payloadMismatch))
		ok = FALSE;

	/* 6. Mid-batch callback failure downgrades to TCP and releases remaining streams cleanly. */
	sink.receivedCount = 0;
	sink.failOnIndex = 2;
	sink.payloadMismatch = FALSE;
	for (size_t i = 0; i < 5 && ok; i++)
	{
		const BYTE pdu[3] = { (BYTE)(DATA_PDU << 4), 7u, (BYTE)(i & 0xFFu) };
		if (!rdpudp_test_mock_tunnel_push_rx(tunnel, pdu, sizeof(pdu)))
			ok = FALSE;
	}
	if (ok && (multitransport_check_fds(multi) != -1 || sink.receivedCount != 3 ||
	           sink.payloadMismatch || multi->failureStage != 102 || !multi->downgradedToTcp ||
	           multi->timerStarted))
		ok = FALSE;

	/* 7. Misrouted channelId triggers failureStage 101 + TCP downgrade with 0 leaks. */
	rdpUdpTunnel* tunnel2 =
	    rdpudp_test_mock_tunnel_new(INITIATE_REQUEST_PROTOCOL_UDPFECR, 0x0101u,
	                                RDPUDP_TUNNEL_STATE_ACTIVE, GetTickCount64());
	if (!tunnel2)
		ok = FALSE;
	else
	{
		multitransport_reset(multi);
		multi->downgradedToTcp = FALSE;
		multi->reliable.tunnel = tunnel2;
		multi->reliable.requestedProtocol = INITIATE_REQUEST_PROTOCOL_UDPFECR;
		multi->reliable.responseSent = TRUE;
		multi->readyMask = FREERDP_UDP_MASK_UDP2;
		multi->activeMask = FREERDP_UDP_MASK_UDP2;
		multi->activeRoutes[0] =
		    (rdpMultitransportRoute){ .channelId = 7u, .tunnelMask = FREERDP_UDP_MASK_UDP2 };
		multi->activeRouteCount = 1;

		const BYTE wrongChannelPdu[3] = { (BYTE)(DATA_PDU << 4), 99u, 0xAAu };
		if (!rdpudp_test_mock_tunnel_push_rx(tunnel2, wrongChannelPdu, sizeof(wrongChannelPdu)) ||
		    multitransport_check_fds(multi) != -1 || multi->failureStage != 101 ||
		    !multi->downgradedToTcp || multi->timerStarted)
			ok = FALSE;
	}

	multitransport_free(multi);
	freerdp_settings_free(settings);
	freerdp_settings_free(origSettings);
	return ok;
}
