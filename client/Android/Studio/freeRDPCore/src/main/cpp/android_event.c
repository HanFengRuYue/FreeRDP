/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Android Event System
 *
 * Copyright 2010-2012 Marc-Andre Moreau <marcandre.moreau@gmail.com>
 * Copyright 2013 Thincast Technologies GmbH, Author: Martin Fleisz
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <freerdp/config.h>

#include <winpr/crt.h>

#include <freerdp/freerdp.h>
#include <freerdp/client.h>
#include <freerdp/input.h>
#include <freerdp/log.h>

#define TAG CLIENT_TAG("android")

#include "android_freerdp.h"
#include "android_cliprdr.h"
#include "android_disp.h"

#define ANDROID_EVENT_QUEUE_CAPACITY 1024ull
#define ANDROID_EVENT_CONTROL_RESERVE 512ull
#define ANDROID_CLIPBOARD_MAX_BYTES (1024ull * 1024ull)

static BOOL android_event_is_cursor_move(const ANDROID_EVENT* event)
{
	if (!event || event->type != EVENT_TYPE_CURSOR)
		return FALSE;
	const ANDROID_EVENT_CURSOR* cursor = (const ANDROID_EVENT_CURSOR*)event;
	return cursor->flags == PTR_FLAGS_MOVE;
}

static BOOL android_event_is_release(const ANDROID_EVENT* event)
{
	if (!event)
		return FALSE;

	switch (event->type)
	{
		case EVENT_TYPE_KEY:
		case EVENT_TYPE_KEY_UNICODE:
			return (((const ANDROID_EVENT_KEY*)event)->flags & KBD_FLAGS_RELEASE) != 0;
		case EVENT_TYPE_CURSOR:
		{
			const UINT16 flags = ((const ANDROID_EVENT_CURSOR*)event)->flags;
			const UINT16 buttons = PTR_FLAGS_BUTTON1 | PTR_FLAGS_BUTTON2 | PTR_FLAGS_BUTTON3;
			return (flags & buttons) != 0 && (flags & PTR_FLAGS_DOWN) == 0;
		}
		case EVENT_TYPE_TOUCH:
			return ((const ANDROID_EVENT_TOUCH*)event)->action == ANDROID_TOUCH_UP;
		case EVENT_TYPE_DISCONNECT:
			return TRUE;
		default:
			return FALSE;
	}
}

static BOOL android_event_is_coalescible(const ANDROID_EVENT* event)
{
	if (!event)
		return FALSE;
	if (android_event_is_cursor_move(event) || event->type == EVENT_TYPE_CLIPBOARD ||
	    event->type == EVENT_TYPE_MONITOR_LAYOUT)
		return TRUE;
	return event->type == EVENT_TYPE_TOUCH &&
	       ((const ANDROID_EVENT_TOUCH*)event)->action == ANDROID_TOUCH_MOVE;
}

static size_t android_event_queue_index(const ANDROID_EVENT_QUEUE* queue, size_t logical)
{
	return (queue->head + logical) % queue->capacity;
}

static ANDROID_EVENT* android_event_queue_at(const ANDROID_EVENT_QUEUE* queue, size_t logical)
{
	return queue->events[android_event_queue_index(queue, logical)];
}

static BOOL android_events_can_replace(const ANDROID_EVENT* queued, const ANDROID_EVENT* incoming)
{
	if (!queued || !incoming || queued->type != incoming->type)
		return FALSE;

	switch (incoming->type)
	{
		case EVENT_TYPE_CURSOR:
			return android_event_is_cursor_move(queued) && android_event_is_cursor_move(incoming);
		case EVENT_TYPE_TOUCH:
		{
			const ANDROID_EVENT_TOUCH* oldTouch = (const ANDROID_EVENT_TOUCH*)queued;
			const ANDROID_EVENT_TOUCH* newTouch = (const ANDROID_EVENT_TOUCH*)incoming;
			return oldTouch->action == ANDROID_TOUCH_MOVE &&
			       newTouch->action == ANDROID_TOUCH_MOVE &&
			       oldTouch->contactId == newTouch->contactId;
		}
		case EVENT_TYPE_CLIPBOARD:
		case EVENT_TYPE_MONITOR_LAYOUT:
			return TRUE;
		default:
			return FALSE;
	}
}

static BOOL android_events_are_duplicate_releases(const ANDROID_EVENT* queued,
                                                  const ANDROID_EVENT* incoming)
{
	if (!android_event_is_release(queued) || !android_event_is_release(incoming) ||
	    queued->type != incoming->type)
		return FALSE;

	switch (incoming->type)
	{
		case EVENT_TYPE_KEY:
		case EVENT_TYPE_KEY_UNICODE:
			return ((const ANDROID_EVENT_KEY*)queued)->scancode ==
			       ((const ANDROID_EVENT_KEY*)incoming)->scancode;
		case EVENT_TYPE_CURSOR:
			return ((const ANDROID_EVENT_CURSOR*)queued)->flags ==
			       ((const ANDROID_EVENT_CURSOR*)incoming)->flags;
		case EVENT_TYPE_TOUCH:
			return ((const ANDROID_EVENT_TOUCH*)queued)->contactId ==
			       ((const ANDROID_EVENT_TOUCH*)incoming)->contactId;
		case EVENT_TYPE_DISCONNECT:
			return TRUE;
		default:
			return FALSE;
	}
}

static void android_event_queue_remove(ANDROID_EVENT_QUEUE* queue, size_t logical)
{
	WINPR_ASSERT(queue);
	WINPR_ASSERT(logical < queue->count);

	const size_t removed = android_event_queue_index(queue, logical);
	android_event_free(queue->events[removed]);
	for (size_t pos = logical; pos + 1 < queue->count; pos++)
	{
		const size_t dst = android_event_queue_index(queue, pos);
		const size_t src = android_event_queue_index(queue, pos + 1);
		queue->events[dst] = queue->events[src];
	}
	queue->count--;
	queue->tail = (queue->head + queue->count) % queue->capacity;
	queue->events[queue->tail] = nullptr;
}

BOOL android_push_event(freerdp* inst, ANDROID_EVENT* event)
{
	if (!inst || !inst->context || !event)
		return FALSE;

	androidContext* aCtx = (androidContext*)inst->context;
	ANDROID_EVENT_QUEUE* queue = aCtx->event_queue;
	if (!queue || !queue->lockInitialized)
		return FALSE;

	BOOL rc = FALSE;
	EnterCriticalSection(&queue->lock);
	if (queue->shuttingDown)
		goto out;

	/* Consecutive high-rate updates are losslessly represented by their newest value. Never
	 * coalesce across a control event: clipboard then Ctrl+V ordering, button coordinates and touch
	 * phases all depend on that boundary. */
	if (queue->count > 0)
	{
		const size_t lastIndex = android_event_queue_index(queue, queue->count - 1);
		ANDROID_EVENT* last = queue->events[lastIndex];
		if (android_events_can_replace(last, event))
		{
			queue->events[lastIndex] = event;
			android_event_free(last);
			rc = TRUE;
			goto signal;
		}
	}

	/* Only a consecutive duplicate release carries no additional state. Searching the whole queue
	 * is incorrect: RELEASE(A), DOWN(A), RELEASE(A) is a valid second key press, and dropping the
	 * final release would leave the remote key held. */
	if (android_event_is_release(event) && queue->count > 0)
	{
		ANDROID_EVENT* last = android_event_queue_at(queue, queue->count - 1);
		if (android_events_are_duplicate_releases(last, event))
		{
			android_event_free(event);
			rc = TRUE;
			goto signal;
		}
	}

	const BOOL protectedEvent = android_event_is_release(event);
	const size_t normalLimit = queue->capacity - ANDROID_EVENT_CONTROL_RESERVE;
	if (!protectedEvent && queue->count >= normalLimit)
		goto out;

	if (queue->count >= queue->capacity)
	{
		/* Release/disconnect events have priority. Evict the oldest move/clipboard first, then a
		 * non-release control. With duplicate release suppression, the reserved half is larger
		 * than the finite keyboard/button/touch state that can require release. */
		size_t victim = SIZE_MAX;
		for (size_t pos = 0; pos < queue->count; pos++)
		{
			if (android_event_is_coalescible(android_event_queue_at(queue, pos)))
			{
				victim = pos;
				break;
			}
		}
		if (victim == SIZE_MAX)
		{
			for (size_t pos = 0; pos < queue->count; pos++)
			{
				if (!android_event_is_release(android_event_queue_at(queue, pos)))
				{
					victim = pos;
					break;
				}
			}
		}
		if (victim == SIZE_MAX)
			goto out;
		android_event_queue_remove(queue, victim);
	}

	queue->events[queue->tail] = event;
	queue->tail = (queue->tail + 1) % queue->capacity;
	queue->count++;
	rc = TRUE;

signal:
	if (!SetEvent(queue->isSet))
	{
		/* The event remains queued: a transient signal failure must not silently discard a key-up.
		 * The FreeRDP loop will either observe the manual-reset event or teardown the queue. */
		WLog_WARN(TAG, "failed to signal Android input queue");
	}
out:
	LeaveCriticalSection(&queue->lock);
	return rc;
}

WINPR_ATTR_NODISCARD
static ANDROID_EVENT* android_pop_event(ANDROID_EVENT_QUEUE* queue)
{
	ANDROID_EVENT* event = nullptr;
	EnterCriticalSection(&queue->lock);
	if (queue->count > 0)
	{
		event = queue->events[queue->head];
		queue->events[queue->head] = nullptr;
		queue->head = (queue->head + 1) % queue->capacity;
		queue->count--;
		if (queue->count == 0)
		{
			queue->head = 0;
			queue->tail = 0;
			(void)ResetEvent(queue->isSet);
		}
	}
	LeaveCriticalSection(&queue->lock);
	return event;
}

WINPR_ATTR_NODISCARD
static BOOL android_process_event(ANDROID_EVENT_QUEUE* queue, freerdp* inst)
{
	rdpContext* context;

	WINPR_ASSERT(queue);
	WINPR_ASSERT(inst);

	context = inst->context;
	WINPR_ASSERT(context);

	ANDROID_EVENT* event = nullptr;
	while ((event = android_pop_event(queue)) != nullptr)
	{
		BOOL rc = FALSE;
		androidContext* afc = (androidContext*)context;

		switch (event->type)
		{
			case EVENT_TYPE_KEY:
			{
				ANDROID_EVENT_KEY* key_event = (ANDROID_EVENT_KEY*)event;

				if (!freerdp_input_send_keyboard_event(context->input, key_event->flags,
				                                       key_event->scancode))
					WLog_WARN(TAG, "send keyboard event failed (non-fatal, keeping session)");

				/* A rejected input PDU must NOT tear down the whole session. */
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_KEY_UNICODE:
			{
				ANDROID_EVENT_KEY* key_event = (ANDROID_EVENT_KEY*)event;

				if (!freerdp_input_send_unicode_keyboard_event(context->input, key_event->flags,
				                                               key_event->scancode))
					WLog_WARN(TAG, "send unicode keyboard event failed (non-fatal) — server may "
					               "not have negotiated unicode input");

				/* A rejected input PDU must NOT tear down the whole session. */
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_KEY_AS_UNICODE:
			{
				ANDROID_EVENT_KEY_AS_UNICODE* key_event = (ANDROID_EVENT_KEY_AS_UNICODE*)event;

				/* The Java side still sends key combinations as virtual keys, so for now no Ctrl,
				 * Alt or Win is in the mask here. */
				rc = freerdp_client_send_key_as_unicode(&afc->common, key_event->flags,
				                                        key_event->str, key_event->scancode,
				                                        key_event->modmask);
			}
			break;

			case EVENT_TYPE_CURSOR:
			{
				ANDROID_EVENT_CURSOR* cursor_event = (ANDROID_EVENT_CURSOR*)event;

				if (!freerdp_input_send_mouse_event(context->input, cursor_event->flags,
				                                    cursor_event->x, cursor_event->y))
					WLog_WARN(TAG, "send mouse event failed (non-fatal, keeping session)");

				/* A rejected input PDU must NOT tear down the whole session. */
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_TOUCH:
			{
				ANDROID_EVENT_TOUCH* touch_event = (ANDROID_EVENT_TOUCH*)event;
				RdpeiClientContext* rdpei = afc->rdpei;

				if (rdpei)
				{
					INT32 contactId = 0;
					UINT trc = CHANNEL_RC_OK;

					switch (touch_event->action)
					{
						case ANDROID_TOUCH_DOWN:
							trc = rdpei->TouchBegin(rdpei, touch_event->contactId, touch_event->x,
							                        touch_event->y, &contactId);
							break;

						case ANDROID_TOUCH_MOVE:
							trc = rdpei->TouchUpdate(rdpei, touch_event->contactId, touch_event->x,
							                         touch_event->y, &contactId);
							break;

						case ANDROID_TOUCH_UP:
							trc = rdpei->TouchEnd(rdpei, touch_event->contactId, touch_event->x,
							                      touch_event->y, &contactId);
							break;

						default:
							break;
					}

					if (trc != CHANNEL_RC_OK)
						WLog_WARN(TAG, "rdpei touch event failed (non-fatal, keeping session)");
				}

				/* Dropped silently when the rdpei channel isn't up — never tear down the session. */
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_CLIPBOARD:
			{
				ANDROID_EVENT_CLIPBOARD* clipboard_event = (ANDROID_EVENT_CLIPBOARD*)event;
				const char* mimeType = clipboard_event->mimeType;
				if (!afc->clipboard || !mimeType)
				{
					WLog_WARN(TAG, "clipboard event dropped before cliprdr initialization");
					rc = TRUE;
					break;
				}

				const UINT32 formatId = ClipboardRegisterFormat(afc->clipboard, mimeType);
				const UINT32 size = clipboard_event->data_length;

				if (size)
				{
					if (!ClipboardSetData(afc->clipboard, formatId, clipboard_event->data, size))
						WLog_WARN(TAG, "clipboard conversion failed (non-fatal)");
				}
				else
					ClipboardEmpty(afc->clipboard);

				/* Clipboard push must be NON-FATAL: the cliprdr channel may not be up yet, or the
					 * server may have declined clipboard redirection (afc->cliprdr == NULL). Log and
					 * keep the session instead of returning FALSE and breaking the main loop, exactly
					 * like the TOUCH/KEY cases (field bug: 手机端复制后连接几秒内断开, same fatal-on-
					 * failure class as the old unicode-key disconnect). */
				if (afc->cliprdr &&
				    android_cliprdr_send_client_format_list(afc->cliprdr) != CHANNEL_RC_OK)
					WLog_WARN(TAG, "cliprdr format-list send failed (non-fatal, keeping session)");
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_MONITOR_LAYOUT:
			{
				const ANDROID_EVENT_MONITOR_LAYOUT* layout =
				    (const ANDROID_EVENT_MONITOR_LAYOUT*)event;
				if (!android_disp_send_monitor_layout(afc, layout->width, layout->height))
					WLog_WARN(TAG, "monitor-layout event could not be sent (non-fatal)");

				/* The channel may close between JNI's readiness check and worker dispatch. The
				 * caller retries until OnGraphicsResize, so a failed send is non-fatal. */
				rc = TRUE;
			}
			break;

			case EVENT_TYPE_DISCONNECT:
			default:
				break;
		}

		android_event_free(event);

		if (!rc)
			return FALSE;
	}

	return TRUE;
}

HANDLE android_get_handle(freerdp* inst)
{
	androidContext* aCtx;

	if (!inst || !inst->context)
		return nullptr;

	aCtx = (androidContext*)inst->context;

	if (!aCtx->event_queue || !aCtx->event_queue->isSet)
		return nullptr;

	return aCtx->event_queue->isSet;
}

BOOL android_check_handle(freerdp* inst)
{
	androidContext* aCtx;

	if (!inst || !inst->context)
		return FALSE;

	aCtx = (androidContext*)inst->context;

	if (!aCtx->event_queue || !aCtx->event_queue->isSet)
		return FALSE;

	if (WaitForSingleObject(aCtx->event_queue->isSet, 0) == WAIT_OBJECT_0)
	{
		if (!android_process_event(aCtx->event_queue, inst))
			return FALSE;
	}

	return TRUE;
}

ANDROID_EVENT_KEY* android_event_key_new(int flags, UINT16 scancode)
{
	ANDROID_EVENT_KEY* event = (ANDROID_EVENT_KEY*)calloc(1, sizeof(ANDROID_EVENT_KEY));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_KEY;
	event->flags = flags;
	event->scancode = scancode;
	return event;
}

static void android_event_key_free(ANDROID_EVENT_KEY* event)
{
	free(event);
}

ANDROID_EVENT_KEY* android_event_unicodekey_new(UINT16 flags, UINT16 key)
{
	ANDROID_EVENT_KEY* event;
	event = (ANDROID_EVENT_KEY*)calloc(1, sizeof(ANDROID_EVENT_KEY));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_KEY_UNICODE;
	event->flags = flags;
	event->scancode = key;
	return event;
}

static void android_event_unicodekey_free(ANDROID_EVENT_KEY* event)
{
	free(event);
}

ANDROID_EVENT_KEY_AS_UNICODE* android_event_key_as_unicode_new(UINT16 flags, UINT32 scancode,
                                                               const WCHAR* wstr, size_t wlen,
                                                               UINT32 modmask)
{
	ANDROID_EVENT_KEY_AS_UNICODE* event =
	    (ANDROID_EVENT_KEY_AS_UNICODE*)calloc(1, sizeof(ANDROID_EVENT_KEY_AS_UNICODE));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_KEY_AS_UNICODE;
	event->flags = flags;
	event->scancode = scancode;
	event->modmask = modmask;

	/* One character, at most a surrogate pair, fits str. Anything else leaves it empty, which
	 * tells freerdp_client_send_key_as_unicode to send the scancode. */
	if (wstr && (wlen > 0) && (wlen <= 2) &&
	    (ConvertWCharNToUtf8(wstr, wlen, event->str, ARRAYSIZE(event->str)) < 0))
		memset(event->str, 0, sizeof(event->str));
	return event;
}

static void android_event_key_as_unicode_free(ANDROID_EVENT_KEY_AS_UNICODE* event)
{
	free(event);
}

ANDROID_EVENT_CURSOR* android_event_cursor_new(UINT16 flags, UINT16 x, UINT16 y)
{
	ANDROID_EVENT_CURSOR* event;
	event = (ANDROID_EVENT_CURSOR*)calloc(1, sizeof(ANDROID_EVENT_CURSOR));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_CURSOR;
	event->x = x;
	event->y = y;
	event->flags = flags;
	return event;
}

static void android_event_cursor_free(ANDROID_EVENT_CURSOR* event)
{
	free(event);
}

ANDROID_EVENT_TOUCH* android_event_touch_new(int contactId, int x, int y, int action)
{
	ANDROID_EVENT_TOUCH* event = (ANDROID_EVENT_TOUCH*)calloc(1, sizeof(ANDROID_EVENT_TOUCH));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_TOUCH;
	event->contactId = contactId;
	event->x = x;
	event->y = y;
	event->action = action;
	return event;
}

static void android_event_touch_free(ANDROID_EVENT_TOUCH* event)
{
	free(event);
}

ANDROID_EVENT_MONITOR_LAYOUT* android_event_monitor_layout_new(UINT32 width, UINT32 height)
{
	ANDROID_EVENT_MONITOR_LAYOUT* event =
	    (ANDROID_EVENT_MONITOR_LAYOUT*)calloc(1, sizeof(ANDROID_EVENT_MONITOR_LAYOUT));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_MONITOR_LAYOUT;
	event->width = width;
	event->height = height;
	return event;
}

static void android_event_monitor_layout_free(ANDROID_EVENT_MONITOR_LAYOUT* event)
{
	free(event);
}

ANDROID_EVENT* android_event_disconnect_new(void)
{
	ANDROID_EVENT* event;
	event = (ANDROID_EVENT*)calloc(1, sizeof(ANDROID_EVENT));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_DISCONNECT;
	return event;
}

static void android_event_disconnect_free(ANDROID_EVENT* event)
{
	free(event);
}

ANDROID_EVENT_CLIPBOARD* android_event_clipboard_new(const void* data, size_t data_length,
                                                     const char* mimeType)
{
	if (!mimeType || strnlen(mimeType, 65) > 64)
		return nullptr;
	const BOOL isText =
	    strcmp(mimeType, "text/plain") == 0 || strcmp(mimeType, "text/plain;charset=utf-8") == 0;
	if ((data_length > 0 && !data) || data_length > ANDROID_CLIPBOARD_MAX_BYTES ||
	    (isText && data_length == ANDROID_CLIPBOARD_MAX_BYTES))
		return nullptr;

	ANDROID_EVENT_CLIPBOARD* event =
	    (ANDROID_EVENT_CLIPBOARD*)calloc(1, sizeof(ANDROID_EVENT_CLIPBOARD));

	if (!event)
		return nullptr;

	event->type = EVENT_TYPE_CLIPBOARD;
	event->mimeType = mimeType ? _strdup(mimeType) : nullptr;

	if (mimeType && !event->mimeType)
	{
		free(event);
		return nullptr;
	}

	if (data && data_length > 0)
	{
		/* Text data needs a null terminator; image data is stored as-is. */
		event->data = isText ? calloc(data_length + 1, sizeof(char)) : malloc(data_length);

		if (!event->data)
		{
			free(event->mimeType);
			free(event);
			return nullptr;
		}

		memcpy(event->data, data, data_length);
		event->data_length = (UINT32)(isText ? data_length + 1 : data_length);
	}

	return event;
}

static void android_event_clipboard_free(ANDROID_EVENT_CLIPBOARD* event)
{
	if (event)
	{
		free(event->data);
		free(event->mimeType);
		free(event);
	}
}

BOOL android_event_queue_init(freerdp* inst)
{
	androidContext* aCtx = (androidContext*)inst->context;
	ANDROID_EVENT_QUEUE* queue;
	queue = (ANDROID_EVENT_QUEUE*)calloc(1, sizeof(ANDROID_EVENT_QUEUE));

	if (!queue)
	{
		WLog_ERR(TAG, "android_event_queue_init: memory allocation failed");
		return FALSE;
	}

	queue->capacity = ANDROID_EVENT_QUEUE_CAPACITY;
	queue->count = 0;
	queue->head = 0;
	queue->tail = 0;
	InitializeCriticalSection(&queue->lock);
	queue->lockInitialized = TRUE;
	queue->isSet = CreateEventA(nullptr, TRUE, FALSE, nullptr);

	if (!queue->isSet)
	{
		DeleteCriticalSection(&queue->lock);
		free(queue);
		return FALSE;
	}

	queue->events = (ANDROID_EVENT**)calloc(queue->capacity, sizeof(ANDROID_EVENT*));

	if (!queue->events)
	{
		WLog_ERR(TAG, "android_event_queue_init: memory allocation failed");
		(void)CloseHandle(queue->isSet);
		DeleteCriticalSection(&queue->lock);
		free(queue);
		return FALSE;
	}

	aCtx->event_queue = queue;
	return TRUE;
}

void android_event_queue_uninit(freerdp* inst)
{
	androidContext* aCtx;
	ANDROID_EVENT_QUEUE* queue;

	if (!inst || !inst->context)
		return;

	aCtx = (androidContext*)inst->context;
	queue = aCtx->event_queue;
	aCtx->event_queue = nullptr;

	if (queue)
	{
		ANDROID_EVENT** events = nullptr;
		size_t count = 0;
		size_t capacity = 0;
		size_t head = 0;
		EnterCriticalSection(&queue->lock);
		queue->shuttingDown = TRUE;
		events = queue->events;
		count = queue->count;
		capacity = queue->capacity;
		head = queue->head;
		queue->events = nullptr;
		queue->capacity = 0;
		queue->count = 0;
		queue->head = 0;
		queue->tail = 0;
		LeaveCriticalSection(&queue->lock);

		for (size_t x = 0; x < count; x++)
			android_event_free(events[(head + x) % capacity]);
		free(events);

		if (queue->isSet)
		{
			if (!CloseHandle(queue->isSet))
				WLog_WARN(TAG, "CloseHandle failed");
			queue->isSet = nullptr;
		}

		if (queue->lockInitialized)
			DeleteCriticalSection(&queue->lock);
		free(queue);
	}
}

void android_event_free(ANDROID_EVENT* event)
{
	if (!event)
		return;

	switch (event->type)
	{
		case EVENT_TYPE_KEY:
			android_event_key_free((ANDROID_EVENT_KEY*)event);
			break;

		case EVENT_TYPE_KEY_UNICODE:
			android_event_unicodekey_free((ANDROID_EVENT_KEY*)event);
			break;

		case EVENT_TYPE_KEY_AS_UNICODE:
			android_event_key_as_unicode_free((ANDROID_EVENT_KEY_AS_UNICODE*)event);
			break;

		case EVENT_TYPE_CURSOR:
			android_event_cursor_free((ANDROID_EVENT_CURSOR*)event);
			break;

		case EVENT_TYPE_TOUCH:
			android_event_touch_free((ANDROID_EVENT_TOUCH*)event);
			break;

		case EVENT_TYPE_DISCONNECT:
			android_event_disconnect_free((ANDROID_EVENT*)event);
			break;

		case EVENT_TYPE_CLIPBOARD:
			android_event_clipboard_free((ANDROID_EVENT_CLIPBOARD*)event);
			break;

		case EVENT_TYPE_MONITOR_LAYOUT:
			android_event_monitor_layout_free((ANDROID_EVENT_MONITOR_LAYOUT*)event);
			break;

		default:
			break;
	}
}
