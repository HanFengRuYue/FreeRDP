/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Android Clipboard Redirection
 *
 * Copyright 2013 Felix Long
 * Copyright 2015 Thincast Technologies GmbH
 * Copyright 2015 DI (FH) Martin Haimberger <martin.haimberger@thincast.com>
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

#include <freerdp/config.h>

#include <jni.h>

#include <winpr/crt.h>
#include <winpr/stream.h>
#include <winpr/sysinfo.h>

#include <freerdp/client/channels.h>
#include <freerdp/client/cliprdr.h>
#include <freerdp/log.h>

#include "android_cliprdr.h"
#include "android_jni_utils.h"
#include "android_jni_callback.h"

#define TAG CLIENT_TAG("android.cliprdr")
#define ANDROID_CLIPBOARD_MAX_BYTES (1024u * 1024u)
#define ANDROID_CLIPBOARD_MAX_FORMATS 4096u
#define ANDROID_CLIPBOARD_MAX_FORMAT_NAME_BYTES 256u
#define ANDROID_CLIPBOARD_REQUEST_TIMEOUT_MS 10000ull

static void android_cliprdr_free_formats(CLIPRDR_FORMAT* formats, UINT32 numFormats)
{
	if (!formats)
		return;

	for (UINT32 index = 0; index < numFormats; index++)
		free(formats[index].formatName);

	free(formats);
}

UINT android_cliprdr_send_client_format_list(CliprdrClientContext* cliprdr)
{
	UINT rc = ERROR_INTERNAL_ERROR;
	UINT32 formatId = 0;
	UINT32 numFormats = 0;
	UINT32* pFormatIds = nullptr;
	const char* formatName = nullptr;
	CLIPRDR_FORMAT* formats = nullptr;
	CLIPRDR_FORMAT_LIST formatList = WINPR_C_ARRAY_INIT;

	if (!cliprdr)
		return ERROR_INVALID_PARAMETER;

	androidContext* afc = (androidContext*)cliprdr->custom;

	if (!afc || !afc->cliprdr)
		return ERROR_INVALID_PARAMETER;

	numFormats = ClipboardGetFormatIds(afc->clipboard, &pFormatIds);
	if (numFormats > ANDROID_CLIPBOARD_MAX_FORMATS || (numFormats > 0 && !pFormatIds))
		goto fail;
	formats = numFormats > 0 ? (CLIPRDR_FORMAT*)calloc(numFormats, sizeof(CLIPRDR_FORMAT)) : nullptr;

	if (numFormats > 0 && !formats)
		goto fail;

	for (UINT32 index = 0; index < numFormats; index++)
	{
		formatId = pFormatIds[index];
		formatName = ClipboardGetFormatName(afc->clipboard, formatId);
		formats[index].formatId = formatId;
		formats[index].formatName = nullptr;

		if ((formatId > CF_MAX) && formatName)
		{
			if (strnlen(formatName, ANDROID_CLIPBOARD_MAX_FORMAT_NAME_BYTES + 1u) >
			    ANDROID_CLIPBOARD_MAX_FORMAT_NAME_BYTES)
				goto fail;
			formats[index].formatName = _strdup(formatName);

			if (!formats[index].formatName)
				goto fail;
		}
	}

	formatList.common.msgFlags = 0;
	formatList.numFormats = numFormats;
	formatList.formats = formats;
	formatList.common.msgType = CB_FORMAT_LIST;

	if (!afc->cliprdr->ClientFormatList)
		goto fail;

	rc = afc->cliprdr->ClientFormatList(afc->cliprdr, &formatList);
fail:
	free(pFormatIds);
	android_cliprdr_free_formats(formats, numFormats);
	return rc;
}

static UINT32 android_cliprdr_preferred_text_format(const androidContext* afc)
{
	if (!afc || (afc->numServerFormats > 0 && !afc->serverFormats))
		return 0;

	BOOL hasAnsiText = FALSE;
	for (UINT32 index = 0; index < afc->numServerFormats; index++)
	{
		const UINT32 formatId = afc->serverFormats[index].formatId;
		if (formatId == CF_UNICODETEXT)
			return CF_UNICODETEXT;
		if (formatId == CF_TEXT)
			hasAnsiText = TRUE;
	}

	return hasAnsiText ? CF_TEXT : 0;
}

static void android_cliprdr_expire_stale_request(androidContext* afc)
{
	if (!afc || !afc->clipboardRequestPending)
		return;

	const UINT64 nowMs = GetTickCount64();
	if (nowMs >= afc->clipboardRequestStartedMs &&
	    (nowMs - afc->clipboardRequestStartedMs) >= ANDROID_CLIPBOARD_REQUEST_TIMEOUT_MS)
	{
		WLog_WARN(TAG, "remote clipboard format-data request timed out after %" PRIu64 " ms; resetting",
		          nowMs - afc->clipboardRequestStartedMs);
		afc->requestedFormatId = 0;
		afc->clipboardRequestPending = FALSE;
		afc->clipboardFormatListPending = FALSE;
		afc->clipboardRequestStartedMs = 0;
		if (afc->clipboardRequestEvent)
			(void)SetEvent(afc->clipboardRequestEvent);
	}
}

static UINT android_cliprdr_send_client_format_data_request(CliprdrClientContext* cliprdr,
                                                            UINT32 formatId)
{
	UINT rc = ERROR_INVALID_PARAMETER;
	CLIPRDR_FORMAT_DATA_REQUEST formatDataRequest = WINPR_C_ARRAY_INIT;
	androidContext* afc;

	if (!cliprdr)
		goto fail;

	afc = (androidContext*)cliprdr->custom;

	if (!afc || !afc->clipboardRequestEvent || !cliprdr->ClientFormatDataRequest)
		goto fail;
	android_cliprdr_expire_stale_request(afc);
	if (afc->clipboardRequestPending)
		return ERROR_BUSY;

	formatDataRequest.common.msgType = CB_FORMAT_DATA_REQUEST;
	formatDataRequest.common.msgFlags = 0;
	formatDataRequest.requestedFormatId = formatId;
	afc->requestedFormatId = formatId;
	afc->clipboardRequestPending = TRUE;
	afc->clipboardRequestStartedMs = GetTickCount64();
	(void)ResetEvent(afc->clipboardRequestEvent);
	rc = cliprdr->ClientFormatDataRequest(cliprdr, &formatDataRequest);
	if (rc != CHANNEL_RC_OK)
	{
		afc->requestedFormatId = 0;
		afc->clipboardRequestPending = FALSE;
		afc->clipboardRequestStartedMs = 0;
		(void)SetEvent(afc->clipboardRequestEvent);
	}
fail:
	return rc;
}

static UINT android_cliprdr_request_preferred_text_format(CliprdrClientContext* cliprdr)
{
	if (!cliprdr)
		return ERROR_INVALID_PARAMETER;

	androidContext* afc = (androidContext*)cliprdr->custom;
	if (!afc)
		return ERROR_INVALID_PARAMETER;

	/* CLIPRDR format-data responses carry no requested format ID, so never allow a second request
	 * to overwrite the association. Collapse any number of newer lists into one refresh of the
	 * latest stored list after the current response completes, while still expiring wedged
	 * requests if a server drops or never answers a format-data request. */
	android_cliprdr_expire_stale_request(afc);
	if (afc->clipboardRequestPending)
	{
		afc->clipboardFormatListPending = TRUE;
		return CHANNEL_RC_OK;
	}

	const UINT32 formatId = android_cliprdr_preferred_text_format(afc);
	if (formatId == 0)
		return CHANNEL_RC_OK;
	return android_cliprdr_send_client_format_data_request(cliprdr, formatId);
}

static void android_cliprdr_complete_server_format_data_request(CliprdrClientContext* cliprdr)
{
	if (!cliprdr)
		return;

	androidContext* afc = (androidContext*)cliprdr->custom;
	if (!afc)
		return;

	const BOOL requestLatest = afc->clipboardFormatListPending;
	afc->requestedFormatId = 0;
	afc->clipboardRequestPending = FALSE;
	afc->clipboardFormatListPending = FALSE;
	afc->clipboardRequestStartedMs = 0;
	if (afc->clipboardRequestEvent)
		(void)SetEvent(afc->clipboardRequestEvent);

	if (requestLatest)
	{
		const UINT rc = android_cliprdr_request_preferred_text_format(cliprdr);
		if (rc != CHANNEL_RC_OK)
			WLog_WARN(TAG, "requesting the latest remote clipboard failed: %" PRIu32, rc);
	}
}

static UINT android_cliprdr_send_client_capabilities(CliprdrClientContext* cliprdr)
{
	CLIPRDR_CAPABILITIES capabilities;
	CLIPRDR_GENERAL_CAPABILITY_SET generalCapabilitySet;

	if (!cliprdr || !cliprdr->ClientCapabilities)
		return ERROR_INVALID_PARAMETER;

	capabilities.cCapabilitiesSets = 1;
	capabilities.capabilitySets = (CLIPRDR_CAPABILITY_SET*)&(generalCapabilitySet);
	generalCapabilitySet.capabilitySetType = CB_CAPSTYPE_GENERAL;
	generalCapabilitySet.capabilitySetLength = 12;
	generalCapabilitySet.version = CB_CAPS_VERSION_2;
	generalCapabilitySet.generalFlags = CB_USE_LONG_FORMAT_NAMES;
	return cliprdr->ClientCapabilities(cliprdr, &capabilities);
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_monitor_ready(CliprdrClientContext* cliprdr,
                                          const CLIPRDR_MONITOR_READY* monitorReady)
{
	UINT rc;
	androidContext* afc;

	if (!cliprdr || !monitorReady)
		return ERROR_INVALID_PARAMETER;

	afc = (androidContext*)cliprdr->custom;

	if (!afc)
		return ERROR_INVALID_PARAMETER;

	if ((rc = android_cliprdr_send_client_capabilities(cliprdr)) != CHANNEL_RC_OK)
		return rc;

	if ((rc = android_cliprdr_send_client_format_list(cliprdr)) != CHANNEL_RC_OK)
		return rc;

	afc->clipboardSync = TRUE;
	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_server_capabilities(CliprdrClientContext* cliprdr,
                                                const CLIPRDR_CAPABILITIES* capabilities)
{
	CLIPRDR_CAPABILITY_SET* capabilitySet;
	androidContext* afc;

	if (!cliprdr || !capabilities)
		return ERROR_INVALID_PARAMETER;

	afc = (androidContext*)cliprdr->custom;

	if (!afc)
		return ERROR_INVALID_PARAMETER;

	for (UINT32 index = 0; index < capabilities->cCapabilitiesSets; index++)
	{
		capabilitySet = &(capabilities->capabilitySets[index]);

		if ((capabilitySet->capabilitySetType == CB_CAPSTYPE_GENERAL) &&
		    (capabilitySet->capabilitySetLength >= CB_CAPSTYPE_GENERAL_LEN))
		{
			CLIPRDR_GENERAL_CAPABILITY_SET* generalCapabilitySet =
			    (CLIPRDR_GENERAL_CAPABILITY_SET*)capabilitySet;
			afc->clipboardCapabilities = generalCapabilitySet->generalFlags;
			break;
		}
	}

	return CHANNEL_RC_OK;
}

static UINT android_cliprdr_send_client_format_list_response(CliprdrClientContext* cliprdr,
                                                             BOOL status)
{
	CLIPRDR_FORMAT_LIST_RESPONSE formatListResponse = WINPR_C_ARRAY_INIT;

	formatListResponse.common.msgType = CB_FORMAT_LIST_RESPONSE;
	formatListResponse.common.msgFlags = status ? CB_RESPONSE_OK : CB_RESPONSE_FAIL;
	formatListResponse.common.dataLen = 0;

	if (!cliprdr || !cliprdr->ClientFormatListResponse)
		return ERROR_INVALID_PARAMETER;

	return cliprdr->ClientFormatListResponse(cliprdr, &formatListResponse);
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_server_format_list(CliprdrClientContext* cliprdr,
                                               const CLIPRDR_FORMAT_LIST* formatList)
{
	androidContext* afc;

	if (!cliprdr || !formatList)
		return ERROR_INVALID_PARAMETER;

	afc = (androidContext*)cliprdr->custom;

	if (!afc)
		return ERROR_INVALID_PARAMETER;

	android_cliprdr_free_formats(afc->serverFormats, afc->numServerFormats);
	afc->serverFormats = nullptr;
	afc->numServerFormats = 0;

	if (formatList->numFormats < 1)
		return android_cliprdr_send_client_format_list_response(cliprdr, TRUE);
	if (!formatList->formats || formatList->numFormats > ANDROID_CLIPBOARD_MAX_FORMATS)
	{
		WLog_WARN(TAG, "remote clipboard format list rejected: %" PRIu32 " entries",
		          formatList->numFormats);
		return ERROR_INVALID_DATA;
	}

	afc->numServerFormats = formatList->numFormats;
	afc->serverFormats = (CLIPRDR_FORMAT*)calloc(afc->numServerFormats, sizeof(CLIPRDR_FORMAT));

	if (!afc->serverFormats)
	{
		afc->numServerFormats = 0;
		return CHANNEL_RC_NO_MEMORY;
	}

	for (UINT32 index = 0; index < afc->numServerFormats; index++)
	{
		afc->serverFormats[index].formatId = formatList->formats[index].formatId;
		afc->serverFormats[index].formatName = nullptr;

		if (formatList->formats[index].formatName)
		{
			if (strnlen(formatList->formats[index].formatName,
			            ANDROID_CLIPBOARD_MAX_FORMAT_NAME_BYTES + 1u) >
			    ANDROID_CLIPBOARD_MAX_FORMAT_NAME_BYTES)
			{
				for (UINT32 cleanup = 0; cleanup < afc->numServerFormats; cleanup++)
					free(afc->serverFormats[cleanup].formatName);
				free(afc->serverFormats);
				afc->serverFormats = nullptr;
				afc->numServerFormats = 0;
				return ERROR_INVALID_DATA;
			}
			afc->serverFormats[index].formatName = _strdup(formatList->formats[index].formatName);

			if (!afc->serverFormats[index].formatName)
			{
				for (UINT32 cleanup = 0; cleanup < afc->numServerFormats; cleanup++)
					free(afc->serverFormats[cleanup].formatName);
				free(afc->serverFormats);
				afc->serverFormats = nullptr;
				afc->numServerFormats = 0;
				return CHANNEL_RC_NO_MEMORY;
			}
		}
	}

	const UINT rc = android_cliprdr_send_client_format_list_response(cliprdr, TRUE);
	if (rc != CHANNEL_RC_OK)
		return rc;

	/* PocketRDP's Java bridge supports text only. The helper scans the whole list so an ANSI
	 * advertisement that happens to come first can never mask a later Unicode format. */
	return android_cliprdr_request_preferred_text_format(cliprdr);
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT
android_cliprdr_server_format_list_response(CliprdrClientContext* cliprdr,
                                            const CLIPRDR_FORMAT_LIST_RESPONSE* formatListResponse)
{
	if (!cliprdr || !formatListResponse)
		return ERROR_INVALID_PARAMETER;

	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT
android_cliprdr_server_lock_clipboard_data(CliprdrClientContext* cliprdr,
                                           const CLIPRDR_LOCK_CLIPBOARD_DATA* lockClipboardData)
{
	if (!cliprdr || !lockClipboardData)
		return ERROR_INVALID_PARAMETER;

	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_server_unlock_clipboard_data(
    CliprdrClientContext* cliprdr, const CLIPRDR_UNLOCK_CLIPBOARD_DATA* unlockClipboardData)
{
	if (!cliprdr || !unlockClipboardData)
		return ERROR_INVALID_PARAMETER;

	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT
android_cliprdr_server_format_data_request(CliprdrClientContext* cliprdr,
                                           const CLIPRDR_FORMAT_DATA_REQUEST* formatDataRequest)
{
	UINT rc;
	BYTE* data;
	UINT32 size;
	UINT32 formatId;
	CLIPRDR_FORMAT_DATA_RESPONSE response = WINPR_C_ARRAY_INIT;
	androidContext* afc;

	if (!cliprdr || !formatDataRequest || !cliprdr->ClientFormatDataResponse)
		return ERROR_INVALID_PARAMETER;

	afc = (androidContext*)cliprdr->custom;

	if (!afc)
		return ERROR_INVALID_PARAMETER;

	formatId = formatDataRequest->requestedFormatId;
	data = (BYTE*)ClipboardGetData(afc->clipboard, formatId, &size);
	if (size > ANDROID_CLIPBOARD_MAX_BYTES)
	{
		WLog_WARN(TAG, "local clipboard payload rejected: %" PRIu32 " bytes exceeds cap", size);
		free(data);
		data = nullptr;
		size = 0;
	}
	response.common.msgFlags = CB_RESPONSE_OK;
	response.common.dataLen = size;
	response.requestedFormatData = data;

	if (!data)
	{
		response.common.msgFlags = CB_RESPONSE_FAIL;
		response.common.dataLen = 0;
		response.requestedFormatData = nullptr;
	}

	rc = cliprdr->ClientFormatDataResponse(cliprdr, &response);
	free(data);
	return rc;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT
android_cliprdr_server_format_data_response(CliprdrClientContext* cliprdr,
                                            const CLIPRDR_FORMAT_DATA_RESPONSE* formatDataResponse)
{
	if (!cliprdr || !formatDataResponse)
		return ERROR_INVALID_PARAMETER;

	androidContext* afc = (androidContext*)cliprdr->custom;
	if (!afc)
		return ERROR_INVALID_PARAMETER;

	freerdp* instance = ((rdpContext*)afc)->instance;
	if (!instance)
		return ERROR_INVALID_PARAMETER;

	if (!afc->clipboardRequestPending)
	{
		WLog_WARN(TAG, "unsolicited remote clipboard response ignored");
		return CHANNEL_RC_OK;
	}

	const UINT32 formatId = afc->requestedFormatId;

	/* A newer FormatList supersedes this response. Do not briefly publish stale clipboard data;
	 * completion below immediately requests the preferred text format from the latest list. */
	if (afc->clipboardFormatListPending)
		goto complete;
	if ((formatDataResponse->common.msgFlags & CB_RESPONSE_FAIL) != 0)
		goto complete;
	if (formatId != CF_TEXT && formatId != CF_UNICODETEXT)
	{
		/* PocketRDP exposes text clipboard synchronization only. Do not decode unsolicited image
		 * or custom payloads that have no Java consumer. */
		goto complete;
	}

	UINT32 size = formatDataResponse->common.dataLen;
	if (size > ANDROID_CLIPBOARD_MAX_BYTES)
	{
		WLog_WARN(TAG, "remote clipboard payload rejected: %" PRIu32 " bytes exceeds cap", size);
		goto complete;
	}

	if ((size > 0 && !formatDataResponse->requestedFormatData) ||
	    !ClipboardSetData(afc->clipboard, formatId, formatDataResponse->requestedFormatData, size))
	{
		WLog_WARN(TAG, "remote clipboard payload conversion failed (non-fatal)");
		goto complete;
	}

	JNIEnv* env = nullptr;
	const UINT32 plainFormatId = ClipboardRegisterFormat(afc->clipboard, "text/plain");
	char* data = (char*)ClipboardGetData(afc->clipboard, plainFormatId, &size);
	if (data)
	{
		const jboolean attached = jni_attach_thread(&env);
		if (env)
		{
			size = strnlen(data, size);
			jstring jdata = jniNewStringUTF(env, data, (int)size);
			if (jdata && !(*env)->ExceptionCheck(env))
			{
				freerdp_callback("OnRemoteClipboardChanged", "(JLjava/lang/String;)V",
				                 (jlong)instance, jdata);
				(*env)->DeleteLocalRef(env, jdata);
			}
			if ((*env)->ExceptionCheck(env))
				(*env)->ExceptionClear(env);
		}
		free(data);
		if (attached == JNI_TRUE)
			jni_detach_thread();
	}

complete:
	android_cliprdr_complete_server_format_data_request(cliprdr);
	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_server_file_contents_request(
    CliprdrClientContext* cliprdr, const CLIPRDR_FILE_CONTENTS_REQUEST* fileContentsRequest)
{
	if (!cliprdr || !fileContentsRequest)
		return ERROR_INVALID_PARAMETER;

	return CHANNEL_RC_OK;
}

/**
 * Function description
 *
 * @return 0 on success, otherwise a Win32 error code
 */
static UINT android_cliprdr_server_file_contents_response(
    CliprdrClientContext* cliprdr, const CLIPRDR_FILE_CONTENTS_RESPONSE* fileContentsResponse)
{
	if (!cliprdr || !fileContentsResponse)
		return ERROR_INVALID_PARAMETER;

	return CHANNEL_RC_OK;
}

BOOL android_cliprdr_init(androidContext* afc, CliprdrClientContext* cliprdr)
{
	wClipboard* clipboard;
	HANDLE hevent;

	if (!afc || !cliprdr)
		return FALSE;

	if (!(hevent = CreateEvent(nullptr, TRUE, FALSE, nullptr)))
		return FALSE;

	if (!(clipboard = ClipboardCreate()))
	{
		(void)CloseHandle(hevent);
		return FALSE;
	}

	afc->cliprdr = cliprdr;
	afc->clipboard = clipboard;
	afc->requestedFormatId = 0;
	afc->clipboardRequestPending = FALSE;
	afc->clipboardFormatListPending = FALSE;
	afc->clipboardRequestStartedMs = 0;
	afc->clipboardRequestEvent = hevent;
	cliprdr->custom = (void*)afc;
	cliprdr->MonitorReady = android_cliprdr_monitor_ready;
	cliprdr->ServerCapabilities = android_cliprdr_server_capabilities;
	cliprdr->ServerFormatList = android_cliprdr_server_format_list;
	cliprdr->ServerFormatListResponse = android_cliprdr_server_format_list_response;
	cliprdr->ServerLockClipboardData = android_cliprdr_server_lock_clipboard_data;
	cliprdr->ServerUnlockClipboardData = android_cliprdr_server_unlock_clipboard_data;
	cliprdr->ServerFormatDataRequest = android_cliprdr_server_format_data_request;
	cliprdr->ServerFormatDataResponse = android_cliprdr_server_format_data_response;
	cliprdr->ServerFileContentsRequest = android_cliprdr_server_file_contents_request;
	cliprdr->ServerFileContentsResponse = android_cliprdr_server_file_contents_response;
	return TRUE;
}

BOOL android_cliprdr_uninit(androidContext* afc, CliprdrClientContext* cliprdr)
{
	if (!afc || !cliprdr)
		return FALSE;

	cliprdr->custom = nullptr;
	afc->cliprdr = nullptr;
	android_cliprdr_free_formats(afc->serverFormats, afc->numServerFormats);
	afc->serverFormats = nullptr;
	afc->numServerFormats = 0;
	afc->requestedFormatId = 0;
	afc->clipboardRequestPending = FALSE;
	afc->clipboardFormatListPending = FALSE;
	afc->clipboardRequestStartedMs = 0;
	if (afc->clipboard)
		ClipboardDestroy(afc->clipboard);
	afc->clipboard = nullptr;
	if (afc->clipboardRequestEvent)
		(void)CloseHandle(afc->clipboardRequestEvent);
	afc->clipboardRequestEvent = nullptr;
	return TRUE;
}
